// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{card::ApduResponse, policy::Policy};
use anyhow::{Context, Result, bail, ensure};
use std::{fs::File, io::Read, path::Path, time::UNIX_EPOCH};
pub use tpm2_cli::openpgp::Slot;
use tpm2_cli::openpgp::{Certificate, Selector};
use tpm2_crypto::tpm_make_name;
use tpm2_device::{TpmDevice, TpmHmacAuth, TpmHmacSession, TpmPolicySession, TpmSession};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::TpmHandle,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bEccPoint, Tpm2bName, Tpm2bPrivate, Tpm2bPublic,
        TpmAlgId, TpmCc, TpmEccCurve, TpmHt, TpmRh, TpmSt, TpmaObject, TpmsEccPoint,
        TpmsSchemeHash, TpmtPublic, TpmtRsaDecrypt, TpmtSigScheme, TpmtTkHashcheck, TpmuAsymScheme,
        TpmuPublicId, TpmuPublicParms, TpmuSigScheme, TpmuSignature,
    },
    frame::{
        TpmEcdhZGenCommand, TpmEcdhZGenResponse, TpmLoadCommand, TpmLoadResponse, TpmResponse,
        TpmRsaDecryptCommand, TpmRsaDecryptResponse, TpmSignCommand, TpmSignResponse,
    },
};
use tpm2_tpmkey::{MAX_KEY_FILE_SIZE, TpmKeyFile, TpmKeyType};
use zeroize::{Zeroize, Zeroizing};

const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const SIGNING_HASH: TpmAlgId = TpmAlgId::Sha256;
const SHA256_INFO: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 0x20,
];

pub struct Key {
    pub slot: Slot,
    pub attributes: Vec<u8>,
    pub fingerprint: [u8; 20],
    pub created: [u8; 4],
    pub public: Vec<u8>,
    pub policy: Policy,
    name: Tpm2bName,
    load: TpmLoadCommand,
}

fn coordinate(bytes: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= 32,
        "invalid P-256 component"
    );
    let mut field = [0; 32];
    field[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(field)
}

impl Key {
    pub fn read(path: &Path, certificate: &Certificate) -> Result<Self> {
        let file = File::open(path)?;
        // Keep the overflow probe in the same zeroizing allocation as the key.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_SIZE + 2));
        file.take(u64::try_from(MAX_KEY_FILE_SIZE)? + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_KEY_FILE_SIZE, "TPMKey exceeds 64 KiB");
        let key = TpmKeyFile::from_bytes(&bytes)?;
        ensure!(
            key.kind() == TpmKeyType::Loadable
                && !key.rsa_parent()
                && TpmHt::from_handle(key.parent().value()) == Some(TpmHt::Persistent),
            "expected a loadable TPMKey under a persistent ECC parent"
        );
        let (public, rest) = Tpm2bPublic::unmarshal(key.public())?;
        ensure!(rest.is_empty(), "trailing public data");
        let (private, rest) = Tpm2bPrivate::unmarshal(key.private())?;
        ensure!(rest.is_empty(), "trailing private data");
        let (material, subkey) = Self::card_public(&public, certificate)?;
        let slot = subkey.slot;
        let fingerprint = subkey.key.fingerprint().as_bytes().try_into()?;
        let created = u32::try_from(
            subkey
                .key
                .creation_time()
                .duration_since(UNIX_EPOCH)?
                .as_secs(),
        )?
        .to_be_bytes();
        let (usage, command) = match slot {
            Slot::Sign | Slot::Authenticate => (TpmaObject::SIGN_ENCRYPT, TpmCc::Sign),
            Slot::Decrypt if public.object_type == TpmAlgId::Rsa => {
                (TpmaObject::DECRYPT, TpmCc::RsaDecrypt)
            }
            Slot::Decrypt => (TpmaObject::DECRYPT, TpmCc::EcdhZGen),
        };
        ensure!(
            public.object_attributes == (usage | TpmaObject::ADMIN_WITH_POLICY),
            "expected a policy-only {slot} key (import with --loadable --lock and no password)"
        );
        Ok(Self {
            policy: Policy::check(&key, &public, command)?,
            name: tpm_make_name(&public)?,
            slot,
            attributes: Self::card_attributes(&public, slot)?,
            fingerprint,
            created,
            public: crate::card::tlv(0x7f49, &material),
            load: TpmLoadCommand {
                handles: [key.parent()],
                in_public: public,
                in_private: private,
            },
        })
    }

    fn card_public<'a>(
        public: &Tpm2bPublic,
        certificate: &'a Certificate,
    ) -> Result<(Vec<u8>, tpm2_cli::openpgp::Subkey<'a>)> {
        Ok(match (&public.parameters, &public.unique) {
            (TpmuPublicParms::Ecc(p), TpmuPublicId::Ecc(q)) => {
                ensure!(p.curve_id == TpmEccCurve::NistP256, "expected a P-256 key");
                let point = [&[4][..], &coordinate(&q.x)?, &coordinate(&q.y)?].concat();
                (
                    crate::card::tlv(0x86, &point),
                    certificate.find(&Selector::P256(&point))?,
                )
            }
            (TpmuPublicParms::Rsa(p), TpmuPublicId::Rsa(n)) => {
                let bits = p.key_bits.value();
                ensure!(
                    matches!(bits, 2048 | 3072 | 4096)
                        && n.len() * 8 == usize::from(bits)
                        && n[0] >= 128
                        && matches!(p.exponent.value(), 0 | 65537),
                    "unsupported RSA key"
                );
                (
                    [
                        crate::card::tlv(0x81, n),
                        crate::card::tlv(0x82, &[1, 0, 1]),
                    ]
                    .concat(),
                    certificate.find(&Selector::Rsa(n))?,
                )
            }
            _ => bail!("expected a P-256 or RSA key"),
        })
    }

    fn card_attributes(public: &Tpm2bPublic, slot: Slot) -> Result<Vec<u8>> {
        let decrypt = slot == Slot::Decrypt;
        let (actual, details, expected, attributes) = match &public.parameters {
            TpmuPublicParms::Ecc(p) => (
                p.scheme.scheme,
                p.scheme.details,
                if decrypt {
                    TpmAlgId::Ecdh
                } else {
                    TpmAlgId::Ecdsa
                },
                [&[if decrypt { 18 } else { 19 }][..], P256].concat(),
            ),
            TpmuPublicParms::Rsa(p) => {
                let [hi, lo] = p.key_bits.value().to_be_bytes();
                (
                    p.scheme.scheme,
                    p.scheme.details,
                    if decrypt {
                        TpmAlgId::Rsaes
                    } else {
                        TpmAlgId::Rsassa
                    },
                    vec![1, hi, lo, 0, 32, 0],
                )
            }
            _ => bail!("expected a P-256 or RSA key"),
        };
        ensure!(
            actual == expected || actual == TpmAlgId::Null,
            "expected a {expected:?} key for {slot}"
        );
        if !decrypt && actual != TpmAlgId::Null {
            ensure!(
                details
                    == TpmuAsymScheme::Hash(TpmsSchemeHash {
                        hash_alg: SIGNING_HASH
                    }),
                "expected SHA-256 for the fixed {expected:?} scheme of the {slot} key"
            );
        }
        Ok(attributes)
    }

    pub fn with_loaded<T>(
        &self,
        device: &mut TpmDevice,
        parent: &TpmtPublic,
        parent_auth: &Tpm2bAuth,
        operation: impl FnOnce(&mut TpmDevice, TpmHandle) -> Result<T>,
    ) -> Result<T> {
        let [handle] = self.load.handles;
        let auth = TpmHmacAuth {
            auth_value: parent_auth,
            names: &[tpm_make_name(parent)?],
        };
        let mut session = TpmHmacSession::open_salted(device, handle, parent)?;
        let response = device
            .transmit_authorized_with(&self.load, &mut session, &auth)
            .map(TpmResponse::unmarshal::<TpmLoadResponse>);
        let flushed = session
            .flush(device)
            .context("flushing storage parent session");
        let loaded = response.context("loading card key under storage parent")??;
        let [handle] = loaded.handles;
        let result = flushed.and_then(|()| {
            ensure!(loaded.name == self.name, "loaded key Name mismatch");
            operation(device, handle)
        });
        let flush = device.flush_context(handle);
        let value = result?;
        flush?;
        Ok(value)
    }

    pub fn execute(
        &self,
        device: &mut TpmDevice,
        parent: &TpmtPublic,
        parent_auth: &Tpm2bAuth,
        auth: &mut TpmPolicySession,
        data: &[u8],
    ) -> Result<ApduResponse> {
        let rsa = self.load.in_public.object_type == TpmAlgId::Rsa;
        let digest = if self.slot == Slot::Decrypt {
            None
        } else if rsa {
            let digest = data
                .strip_prefix(SHA256_INFO)
                .context("expected SHA-256 DigestInfo")?;
            ensure!(digest.len() == 32, "expected a SHA-256 digest");
            Some(Tpm2bDigest::try_from(digest)?)
        } else {
            ensure!(
                matches!(data.len(), 32 | 48 | 64),
                "expected a 32-, 48- or 64-byte ECDSA digest"
            );
            Some(Tpm2bDigest::try_from(&data[..32])?)
        };
        let names = std::slice::from_ref(&self.name);
        self.with_loaded(device, parent, parent_auth, |device, handle| {
            self.policy.restrict(device, auth)?;
            let Some(digest) = digest else {
                return if rsa {
                    rsa_decrypt(device, handle, auth, names, data)
                } else {
                    ecdh(device, handle, auth, names, data)
                };
            };
            let command = TpmSignCommand {
                handles: [handle],
                digest,
                in_scheme: TpmtSigScheme {
                    scheme: if rsa {
                        TpmAlgId::Rsassa
                    } else {
                        TpmAlgId::Ecdsa
                    },
                    details: TpmuSigScheme::Hash(TpmsSchemeHash {
                        hash_alg: SIGNING_HASH,
                    }),
                },
                validation: TpmtTkHashcheck {
                    tag: TpmSt::HashCheck,
                    hierarchy: TpmRh::Null,
                    digest: Tpm2bDigest::default(),
                },
            };
            let response = device
                .transmit_authorized_with(&command, auth, &names)?
                .unmarshal::<TpmSignResponse>()?;
            Ok(match response.signature.signature {
                TpmuSignature::Ecdsa(s) if !rsa && s.hash == SIGNING_HASH => {
                    let components = [coordinate(&s.signature_r)?, coordinate(&s.signature_s)?];
                    ApduResponse::success(components.as_flattened())
                }
                TpmuSignature::Rsassa(s) if rsa && s.hash == SIGNING_HASH => {
                    ApduResponse::success(&s.sig)
                }
                _ => bail!("unexpected TPM signature"),
            })
        })
    }
}

fn rsa_decrypt(
    device: &mut TpmDevice,
    handle: TpmHandle,
    auth: &mut TpmPolicySession,
    names: &[Tpm2bName],
    data: &[u8],
) -> Result<ApduResponse> {
    let command = TpmRsaDecryptCommand {
        handles: [handle],
        cipher_text: data
            .strip_prefix(&[0])
            .context("expected RSA ciphertext")?
            .try_into()?,
        in_scheme: TpmtRsaDecrypt {
            scheme: TpmAlgId::Rsaes,
            ..Default::default()
        },
        label: Tpm2bData::default(),
    };
    let mut response = device
        .transmit_authorized_with(&command, auth, &names)?
        .unmarshal::<TpmRsaDecryptResponse>()?;
    let result = ApduResponse::success(&response.message);
    response.message.as_mut().zeroize();
    Ok(result)
}

fn ecdh(
    device: &mut TpmDevice,
    handle: TpmHandle,
    auth: &mut TpmPolicySession,
    names: &[Tpm2bName],
    data: &[u8],
) -> Result<ApduResponse> {
    let point = data
        .strip_prefix(&[0xa6, 70, 0x7f, 0x49, 67, 0x86, 65, 4])
        .context("expected P-256 point")?;
    ensure!(point.len() == 64, "invalid P-256 point");
    let command = TpmEcdhZGenCommand {
        handles: [handle],
        in_point: Tpm2bEccPoint {
            inner: TpmsEccPoint {
                x: point[..32].try_into()?,
                y: point[32..].try_into()?,
            },
        },
    };
    let mut response = device
        .transmit_authorized_with(&command, auth, &names)?
        .unmarshal::<TpmEcdhZGenResponse>()?;
    let result = coordinate(&response.out_point.x).map(|mut x| {
        let reply = ApduResponse::success(&x);
        x.zeroize();
        reply
    });
    response.out_point.inner.x.as_mut().zeroize();
    response.out_point.inner.y.as_mut().zeroize();
    result
}
