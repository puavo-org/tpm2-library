// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, bail, ensure};
use openssl::{bn::BigNum, ecdsa::EcdsaSig};
use tpm2_device::{TpmDevice, TpmPassword};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::TpmHandle,
    data::{
        Tpm2bData, Tpm2bDigest, Tpm2bPrivate, Tpm2bPublic, Tpm2bSensitiveCreate, TpmAlgId,
        TpmEccCurve, TpmHt, TpmRh, TpmSt, TpmaObject, TpmlPcrSelection, TpmsEccParms, TpmsEccPoint,
        TpmsSchemeHash, TpmtEccScheme, TpmtKdfScheme, TpmtPublic, TpmtSigScheme, TpmtSymDefObject,
        TpmtTkHashcheck, TpmuAsymScheme, TpmuPublicId, TpmuPublicParms, TpmuSignature,
    },
    frame::{
        TpmCreateCommand, TpmCreatePrimaryResponse, TpmCreateResponse, TpmFrame, TpmLoadCommand,
        TpmLoadResponse, TpmSignCommand, TpmSignResponse, TpmUnmarshalBody,
    },
};
use tpm2_tpmkey::{MAX_KEY_FILE_SIZE, TpmKeyFile, TpmKeyType};

const OWNER: TpmHandle = TpmHandle::new(TpmRh::Owner.value());
const SIGNING_HASH: TpmsSchemeHash = TpmsSchemeHash {
    hash_alg: TpmAlgId::Sha256,
};

pub(super) struct CredentialKey {
    public: Tpm2bPublic,
    private: Tpm2bPrivate,
}

impl CredentialKey {
    pub(super) fn create(device: &mut TpmDevice) -> Result<Self> {
        with_owner_primary(device, |device, parent| {
            let command = TpmCreateCommand {
                handles: [parent],
                in_sensitive: Tpm2bSensitiveCreate::default(),
                in_public: Tpm2bPublic {
                    inner: Self::template(),
                },
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            };
            let response = device
                .transmit_authorized(&command, &mut TpmPassword(&[]))?
                .unmarshal::<TpmCreateResponse>()?;
            Self::from_parts(response.out_public, response.out_private)
        })
    }

    pub(super) fn coordinates(&self) -> Result<([u8; 32], [u8; 32])> {
        let TpmuPublicId::Ecc(point) = &self.public.unique else {
            bail!("expected a credential ECC public point");
        };
        Ok((coordinate(&point.x)?, coordinate(&point.y)?))
    }

    pub(super) fn to_der(&self) -> Result<Vec<u8>> {
        TpmKeyFile::from_parts(
            TpmKeyType::Loadable,
            OWNER,
            &self.public,
            &self.private,
            None,
        )?
        .with_empty_auth(true)
        .to_der()
        .context("encode credential TPMKey")
    }

    pub(super) fn from_der(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_KEY_FILE_SIZE,
            "credential TPMKey too large"
        );
        let key = TpmKeyFile::from_der(bytes).context("decode credential TPMKey")?;
        ensure!(
            key.kind() == TpmKeyType::Loadable && key.parent() == OWNER && !key.rsa_parent(),
            "expected a loadable credential TPMKey under the owner ECC primary"
        );
        ensure!(
            key.empty_auth() && key.policy().is_empty() && key.auth_policy().is_none(),
            "expected a credential TPMKey with empty authorization and no policy"
        );
        let (public, rest) = Tpm2bPublic::unmarshal(key.public())?;
        ensure!(rest.is_empty(), "trailing credential public data");
        let (private, rest) = Tpm2bPrivate::unmarshal(key.private())?;
        ensure!(rest.is_empty(), "trailing credential private data");
        Self::from_parts(public, private)
    }

    pub(super) fn sign(&self, device: &mut TpmDevice, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let digest = Tpm2bDigest::try_from(digest.as_slice())?;
        let signature = with_owner_primary(device, |device, parent| {
            let load = TpmLoadCommand {
                handles: [parent],
                in_public: self.public.clone(),
                in_private: self.private.clone(),
            };
            with_transient::<TpmLoadResponse, _>(device, &load, |device, key| {
                let sign = TpmSignCommand {
                    handles: [key],
                    digest,
                    in_scheme: TpmtSigScheme::default(),
                    validation: TpmtTkHashcheck {
                        tag: TpmSt::HashCheck,
                        hierarchy: TpmRh::Null,
                        digest: Tpm2bDigest::default(),
                    },
                };
                Ok(device
                    .transmit_authorized(&sign, &mut TpmPassword(&[]))?
                    .unmarshal::<TpmSignResponse>()?
                    .signature
                    .signature)
            })
        })?;
        let TpmuSignature::Ecdsa(signature) = signature else {
            bail!("expected a TPM ECDSA signature");
        };
        ensure!(
            signature.hash == SIGNING_HASH.hash_alg,
            "expected SHA-256 signature"
        );
        let r = BigNum::from_slice(&signature.signature_r)?;
        let s = BigNum::from_slice(&signature.signature_s)?;
        ensure!(
            (1..=256).contains(&r.num_bits()) && (1..=256).contains(&s.num_bits()),
            "invalid P-256 signature components"
        );
        Ok(EcdsaSig::from_private_components(r, s)?.to_der()?)
    }

    fn template() -> TpmtPublic {
        TpmtPublic {
            object_type: TpmAlgId::Ecc,
            name_alg: TpmAlgId::Sha256,
            object_attributes: TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::NO_DA
                | TpmaObject::SIGN_ENCRYPT,
            auth_policy: Tpm2bDigest::default(),
            parameters: TpmuPublicParms::Ecc(TpmsEccParms {
                symmetric: TpmtSymDefObject::default(),
                scheme: TpmtEccScheme {
                    scheme: TpmAlgId::Ecdsa,
                    details: TpmuAsymScheme::Hash(SIGNING_HASH),
                },
                curve_id: TpmEccCurve::NistP256,
                kdf: TpmtKdfScheme::default(),
            }),
            unique: TpmuPublicId::Ecc(TpmsEccPoint::default()),
        }
    }

    fn from_parts(public: Tpm2bPublic, private: Tpm2bPrivate) -> Result<Self> {
        let mut expected = Self::template();
        expected.unique.clone_from(&public.unique);
        ensure!(
            public.inner == expected,
            "unexpected credential public template"
        );
        ensure!(!private.is_empty(), "missing wrapped credential key");
        let key = Self { public, private };
        key.coordinates()?;
        Ok(key)
    }
}

fn coordinate(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut coordinate = [0; 32];
    ensure!(
        !bytes.is_empty() && bytes.len() <= coordinate.len(),
        "invalid P-256 coordinate length"
    );
    coordinate[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(coordinate)
}

fn with_owner_primary<T>(
    device: &mut TpmDevice,
    operation: impl FnOnce(&mut TpmDevice, TpmHandle) -> Result<T>,
) -> Result<T> {
    let command = tpm2_cli::storage_primary_command(TpmRh::Owner);
    with_transient::<TpmCreatePrimaryResponse, _>(device, &command, operation)
}

fn with_transient<R: TpmUnmarshalBody, T>(
    device: &mut TpmDevice,
    command: &impl TpmFrame,
    operation: impl FnOnce(&mut TpmDevice, TpmHandle) -> Result<T>,
) -> Result<T> {
    let response = device.transmit_authorized(command, &mut TpmPassword(&[]))?;
    // Recover the handle even if the remaining response parameters fail to decode.
    let (handle, _) = TpmHandle::unmarshal(response.body())?;
    ensure!(
        TpmHt::from_handle(handle.value()) == Some(TpmHt::Transient),
        "expected a transient TPM handle"
    );
    let result = response
        .unmarshal::<R>()
        .context("decode transient TPM response")
        .and_then(|_| operation(device, handle));
    let flush = device
        .flush_context(handle)
        .context("flush transient TPM handle");
    match result {
        Ok(value) => flush.map(|()| value),
        Err(error) => {
            if let Err(flush_error) = flush {
                log::warn!("FIDO2 TPM cleanup failed: {flush_error:#}");
            }
            Err(error)
        }
    }
}
