// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    cli::Task,
    command::{
        CreatePrimary, common::default_symmetric, ek::EndorsementKey, load::replay_policy,
        sign::Scheme, wrap::OuterWrap,
    },
    error::device_err,
    handle::ObjectHandle,
    io::{read_binary, read_public_file, write_binary, write_object, write_secret},
    task::{Auth, TaskContext, TaskState},
};
use anyhow::{Context, Result, bail, ensure};
use argh::FromArgs;
use openssl::{
    pkey::{PKey, Public},
    rand::rand_bytes,
    symm::Cipher,
};
use pem::{EncodeConfig, LineEnding, Pem};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use tpm2_crypto::{TpmEccExternalKey, TpmHash, TpmRsaExternalKey, tpm_make_name};
use tpm2_device::{TpmHmacAuth, TpmPassword, TpmPolicySession, TpmSession};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmUnmarshal, TpmWriter,
    basic::{Tpm2b, TpmHandle},
    data::{
        Tpm2bEncryptedSecret, Tpm2bIdObject, Tpm2bName, Tpm2bPublic, TpmAlgId, TpmCc, TpmEccCurve,
        TpmaObject, TpmtPublic, TpmuAsymScheme, TpmuPublicParms,
    },
    frame::TpmActivateCredentialCommand,
};
use zeroize::Zeroizing;

impl EndorsementKey {
    fn wrap(&self, ak: &AttestationKey, plaintext: &[u8]) -> Result<Credential> {
        let mut seed = Zeroizing::new([0; 32]);
        let secret = match self {
            Self::Rsa(key) => key.credential_seed(&mut seed)?,
            Self::Ecc(key) => key.credential_seed(&mut seed)?,
        };
        let wrapper = OuterWrap {
            hash: TpmHash::Sha256,
            cipher: Cipher::aes_128_cfb128(),
        };
        let blob = wrapper.protect(&*seed, &ak.name, plaintext)?;
        Ok(Credential { blob, secret })
    }
}

pub(super) struct AttestationKey {
    name: Tpm2bName,
    pub key: PKey<Public>,
    pub scheme: Scheme,
}

impl AttestationKey {
    fn decode(public: &[u8]) -> Result<Self> {
        let (decoded, rest) = Tpm2bPublic::unmarshal(public)?;
        ensure!(
            rest.is_empty() && write_object(&decoded)? == public,
            "invalid AK encoding"
        );
        Self::try_from(&decoded.inner)
    }

    pub fn validate_parameters(alg: TpmAlgId, parameters: &TpmuPublicParms) -> Result<Scheme> {
        ensure!(
            matches!(alg, TpmAlgId::Sha256 | TpmAlgId::Sha384 | TpmAlgId::Sha512),
            "AK requires SHA-256, SHA-384 or SHA-512"
        );
        let (algorithm, details) = match parameters {
            TpmuPublicParms::Rsa(rsa) => {
                ensure!(
                    matches!(rsa.key_bits.value(), 2048 | 3072 | 4096)
                        && matches!(rsa.exponent.value(), 0 | 65537)
                        && rsa.symmetric.algorithm == TpmAlgId::Null
                        && matches!(rsa.scheme.scheme, TpmAlgId::Rsassa | TpmAlgId::Rsapss),
                    "expected an RSA-2048/3072/4096 AK with rsassa or rsapss"
                );
                (rsa.scheme.scheme, rsa.scheme.details)
            }
            TpmuPublicParms::Ecc(ecc) => {
                ensure!(
                    matches!(
                        ecc.curve_id,
                        TpmEccCurve::NistP256 | TpmEccCurve::NistP384 | TpmEccCurve::NistP521
                    ) && ecc.symmetric.algorithm == TpmAlgId::Null
                        && ecc.kdf.scheme == TpmAlgId::Null
                        && ecc.scheme.scheme == TpmAlgId::Ecdsa,
                    "expected a NIST P-256/384/521 AK with ecdsa"
                );
                (ecc.scheme.scheme, ecc.scheme.details)
            }
            _ => bail!("expected an RSA or ECC AK"),
        };
        ensure!(
            matches!(details, TpmuAsymScheme::Hash(hash) if hash.hash_alg == alg),
            "AK scheme hash must match its Name algorithm"
        );
        Scheme::new(algorithm, alg.try_into()?)
    }
}

impl TryFrom<&TpmtPublic> for AttestationKey {
    type Error = anyhow::Error;

    fn try_from(public: &TpmtPublic) -> Result<Self> {
        let required = TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::RESTRICTED
            | TpmaObject::SIGN_ENCRYPT;
        let optional =
            TpmaObject::USER_WITH_AUTH | TpmaObject::ADMIN_WITH_POLICY | TpmaObject::NO_DA;
        let attrs = public.object_attributes;
        ensure!(
            attrs.contains(required) && (required | optional).contains(attrs),
            "expected a TPM-generated restricted signing AK"
        );
        let scheme = Self::validate_parameters(public.name_alg, &public.parameters)?;
        ensure!(
            (public.auth_policy.as_ref().is_empty()
                && !attrs.contains(TpmaObject::ADMIN_WITH_POLICY)
                && attrs.contains(TpmaObject::USER_WITH_AUTH))
                || public.auth_policy.as_ref().len() == scheme.hash().size(),
            "invalid AK policy"
        );
        let key = match public.object_type {
            TpmAlgId::Rsa => PKey::try_from(&TpmRsaExternalKey::try_from(public)?)?,
            TpmAlgId::Ecc => PKey::try_from(&TpmEccExternalKey::try_from(public)?)?,
            _ => bail!("invalid AK type"),
        };
        Ok(Self {
            name: tpm_make_name(public)?,
            key,
            scheme,
        })
    }
}

struct Credential {
    blob: Tpm2bIdObject,
    secret: Tpm2bEncryptedSecret,
}

impl Credential {
    const HEADER: &[u8; 8] = b"\xba\xdc\xc0\xde\0\0\0\x01";
    const LIMIT: usize = Self::HEADER.len() + Tpm2bIdObject::SIZE + Tpm2bEncryptedSecret::SIZE;

    fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = vec![0; Self::HEADER.len() + self.blob.len() + self.secret.len()];
        let mut writer = TpmWriter::new(&mut bytes);
        writer.write_bytes(Self::HEADER)?;
        self.blob.marshal(&mut writer)?;
        self.secret.marshal(&mut writer)?;
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let data = bytes
            .strip_prefix(Self::HEADER)
            .context("expected a tpm2-tools v1 credential")?;
        let (blob, rest) = Tpm2bIdObject::unmarshal(data)?;
        let (secret, rest) = Tpm2bEncryptedSecret::unmarshal(rest)?;
        ensure!(rest.is_empty(), "trailing credential data");
        let (mac, encrypted) = Tpm2b::<32>::cast_prefix(blob.as_ref())?;
        ensure!(
            mac.size() == 32 && (3..=34).contains(&encrypted.len()),
            "invalid SHA-256 credential blob"
        );
        ensure!(
            matches!(secret.as_ref().len(), 68 | 256),
            "invalid encrypted seed size"
        );
        Ok(Self { blob, secret })
    }
}

/// AK public area (TPM2B_PUBLIC) and EK certificate (DER) of a client.
pub(super) struct Enrollment {
    pub public: Vec<u8>,
    pub certificate: Vec<u8>,
}

impl Enrollment {
    const PUBLIC: &str = "TSS2 PUBLIC KEY";
    const CERTIFICATE: &str = "CERTIFICATE";

    pub(super) fn read(path: &Path) -> Result<Self> {
        let input = read_public_file(path, 64 * 1024)?;
        let mut blocks = pem::parse_many(&input)?.into_iter();
        match (blocks.next(), blocks.next(), blocks.next()) {
            (Some(public), Some(certificate), None)
                if public.tag() == Self::PUBLIC && certificate.tag() == Self::CERTIFICATE =>
            {
                Ok(Self {
                    public: public.into_contents(),
                    certificate: certificate.into_contents(),
                })
            }
            _ => bail!("expected an AK public area and an EK certificate"),
        }
    }

    pub(super) fn encode(&self) -> String {
        let config = EncodeConfig::new().set_line_ending(LineEnding::LF);
        let blocks = [
            Pem::new(Self::PUBLIC, self.public.as_slice()),
            Pem::new(Self::CERTIFICATE, self.certificate.as_slice()),
        ];
        pem::encode_many_config(&blocks, config)
    }

    pub(super) fn attestation_key(&self) -> Result<AttestationKey> {
        AttestationKey::decode(&self.public)
    }
}

/// Verify the EK certificate and issue an activation challenge.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "challenge", help_triggers("-h", "--help", "help"))]
pub struct Challenge {
    /// enrollment file from create --enrollment
    #[argh(positional)]
    enrollment: PathBuf,
    /// manufacturer CA directory (default: TPM2SH_CA)
    #[argh(option, arg_name = "directory")]
    ca: Option<PathBuf>,
    /// use only local and cached certificates and revocation data
    #[argh(switch)]
    offline: bool,
    /// file for the 32-byte secret
    #[argh(option)]
    secret: PathBuf,
    /// credential file (required if standard output is a terminal)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

impl Task for Challenge {
    fn requires_redirected_stdout(&self) -> bool {
        self.output.is_none()
    }

    fn is_local(&self) -> bool {
        true
    }

    fn validate(&self) -> Result<()> {
        let output = self.output.as_ref();
        ensure!(
            self.enrollment != self.secret
                && output != Some(&self.secret)
                && output != Some(&self.enrollment),
            "separate enrollment, credential and secret files required"
        );
        Ok(())
    }

    fn run(&self, _: &mut TaskContext, writer: &mut dyn Write, _: bool) -> Result<()> {
        let ca = self
            .ca
            .clone()
            .or_else(|| std::env::var_os("TPM2SH_CA").map(PathBuf::from))
            .filter(|dir| !dir.as_os_str().is_empty())
            .context("specify the CA directory with --ca or TPM2SH_CA")?;
        let enrollment = Enrollment::read(&self.enrollment)?;
        let ak = enrollment.attestation_key()?;
        let ek = EndorsementKey::verify(&enrollment.certificate, &ca, self.offline)?;
        let mut plaintext = Zeroizing::new([0; 34]);
        plaintext[..2].copy_from_slice(&32u16.to_be_bytes());
        rand_bytes(&mut plaintext[2..])?;
        let bytes = ek.wrap(&ak, &*plaintext)?.encode()?;
        write_binary(writer, Some(&self.secret), &plaintext[2..])?;
        write_binary(writer, self.output.as_deref(), &bytes)
    }
}

/// Recover the challenge secret with the AK and its parent EK.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "activate", help_triggers("-h", "--help", "help"))]
pub struct Activate {
    /// attestation key handle
    #[argh(positional, arg_name = "attestation-key")]
    attestation_key: ObjectHandle,
    /// binary credential file (default: standard input)
    #[argh(option, short = 'I')]
    input: Option<PathBuf>,
    /// output file (default: hexadecimal on standard output)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

impl Activate {
    /// Returns the handle of the cached parent of the AK.
    fn endorsement_key(&self, state: &TaskState) -> Result<TpmHandle> {
        let cache = state
            .cache
            .as_ref()
            .context("activate requires the vTPM cache (--vtpm or TPM2SH_VTPM)")?;
        let handle = self.attestation_key.into();
        let ak = cache
            .find_by_handle(handle)
            .with_context(|| format!("{handle:08x} is not in the vTPM cache"))?;
        ensure!(
            ak.parent().object_type != TpmAlgId::Null,
            "the AK is a primary key"
        );
        cache
            .handle_by_name(&tpm_make_name(ak.parent())?)
            .context("the AK parent is not in the vTPM cache")
    }
}

impl Task for Activate {
    fn run(&self, context: &mut TaskContext, writer: &mut dyn Write, _: bool) -> Result<()> {
        let credential =
            Credential::decode(&read_binary(self.input.as_deref(), Credential::LIMIT)?)?;
        let (device, state) = context.parts()?;
        let cc = TpmCc::ActivateCredential;
        let ek_handle = self.endorsement_key(state)?;
        ensure!(
            !state.auth_map.contains_key(&ek_handle),
            "EK authorization must target the endorsement hierarchy"
        );
        let ek = state.load_key_by_handle(device, ek_handle)?;
        let (public, ek_name) = device.read_public(ek).map_err(device_err)?;
        state.remember_object_name(ek, &public, ek_name)?;
        let policy = CreatePrimary::ek_policy(state, device)?;
        let secret_size = match public.parameters {
            TpmuPublicParms::Rsa(p)
                if p.key_bits.value() == 2048
                    && p.symmetric == default_symmetric()
                    && p.scheme.scheme == TpmAlgId::Null =>
            {
                256
            }
            TpmuPublicParms::Ecc(p)
                if p.curve_id == TpmEccCurve::NistP256
                    && p.symmetric == default_symmetric()
                    && p.scheme.scheme == TpmAlgId::Null =>
            {
                68
            }
            _ => 0,
        };
        ensure!(
            secret_size != 0
                && public.name_alg == TpmAlgId::Sha256
                && public.auth_policy == policy.digest
                && public.object_attributes
                    == (TpmaObject::FIXED_TPM
                        | TpmaObject::FIXED_PARENT
                        | TpmaObject::SENSITIVE_DATA_ORIGIN
                        | TpmaObject::ADMIN_WITH_POLICY
                        | TpmaObject::RESTRICTED
                        | TpmaObject::DECRYPT),
            "the AK parent is not a TCG low-range EK"
        );
        ensure!(
            credential.secret.as_ref().len() == secret_size,
            "the challenge is for a different EK type"
        );
        let steps = replay_policy(&policy.common, &policy.paths)?;
        let (ak, key, auth) =
            state.resolve_auth_with(device, self.attestation_key.into(), cc, |public| {
                AttestationKey::try_from(public)
            })?;
        let command = TpmActivateCredentialCommand {
            handles: [ak, ek],
            credential_blob: credential.blob,
            secret: credential.secret,
        };
        let mut session = TpmPolicySession::builder()
            .with_auth_hash(public.name_alg)
            .open(device)
            .map_err(device_err)?;
        let result = state
            .run_policy(device, &session, &steps, cc)
            .and_then(|()| {
                let response = match &auth {
                    Auth::Password(value) => device.transmit_with_policy(
                        &command,
                        &mut TpmPassword(value.as_ref()),
                        &(),
                        &mut session,
                    ),
                    Auth::Hmac(value) => {
                        let hmac = state.hmac_session(device)?;
                        let input = TpmHmacAuth {
                            auth_value: value,
                            names: &[key.name, ek_name],
                        };
                        device.transmit_with_policy(&command, hmac, &input, &mut session)
                    }
                    Auth::Policy(handle) => {
                        let ak_session = state
                            .sessions
                            .get_mut(handle)
                            .context("missing AK session")?;
                        device.transmit_with_policy(&command, ak_session, &(), &mut session)
                    }
                }
                .map_err(device_err)?;
                response.validate(cc)?;
                let (parameters, _) = response.parameters_and_auth(cc)?;
                let recovered = Tpm2b::<32>::cast(parameters)?;
                ensure!(!recovered.is_empty(), "empty credential response");
                write_secret(writer, self.output.as_deref(), recovered.data())
            });
        state.sessions.insert(session.handle(), session);
        result
    }
}
