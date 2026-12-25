// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    card::ApduResponse,
    certificate::{self, Subkey},
};
use anyhow::{Context, Result, bail, ensure};
use std::{fmt, fs::File, io::Read, path::Path};
use tpm2_device::{TpmDevice, TpmPassword};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::TpmHandle,
    data::{
        Tpm2bData, Tpm2bDigest, Tpm2bEccPoint, Tpm2bPrivate, Tpm2bPublic, TpmAlgId, TpmEccCurve,
        TpmHt, TpmRc, TpmRcBase, TpmRh, TpmSt, TpmaObject, TpmsEccPoint, TpmsSchemeHash,
        TpmtRsaDecrypt, TpmtSigScheme, TpmtTkHashcheck, TpmuAsymScheme, TpmuPublicId,
        TpmuPublicParms, TpmuSigScheme, TpmuSignature,
    },
    frame::{
        TpmCreatePrimaryResponse, TpmEcdhZGenCommand, TpmEcdhZGenResponse, TpmLoadCommand,
        TpmLoadResponse, TpmRsaDecryptCommand, TpmRsaDecryptResponse, TpmSignCommand,
        TpmSignResponse,
    },
};
use tpm2_tpmkey::{MAX_KEY_FILE_SIZE, TpmKeyFile, TpmKeyType};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Sign,
    Decrypt,
    Authenticate,
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sign => "signing",
            Self::Decrypt => "decryption",
            Self::Authenticate => "authentication",
        })
    }
}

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
    load: Load,
}

struct Load(TpmLoadCommand);

impl Drop for Load {
    fn drop(&mut self) {
        self.0.in_private.zeroize();
    }
}

fn load_and_execute<T>(
    device: &mut TpmDevice,
    load: &TpmLoadCommand,
    operation: impl FnOnce(&mut TpmDevice, TpmHandle) -> Result<T>,
) -> Result<T> {
    let [handle] = device
        .transmit_authorized(load, &mut TpmPassword(&[]))?
        .unmarshal::<TpmLoadResponse>()?
        .handles;
    match operation(device, handle) {
        Ok(value) => {
            device.flush_context(handle)?;
            Ok(value)
        }
        Err(err) => {
            let _ = device.flush_context(handle);
            Err(err)
        }
    }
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
    pub fn read(path: &Path, certificate: &[Subkey]) -> Result<Self> {
        let file = File::open(path)?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(u64::try_from(MAX_KEY_FILE_SIZE)? + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_KEY_FILE_SIZE, "TPMKey exceeds 64 KiB");
        let key = TpmKeyFile::from_bytes(&bytes)?;
        ensure!(
            key.kind() != TpmKeyType::Importable,
            "importable TPMKeys are not supported; use `tpm2sh import --loadable` with the original private key on the target TPM"
        );
        ensure!(
            key.kind() == TpmKeyType::Loadable && !key.rsa_parent(),
            "expected a loadable TPMKey under an ECC parent"
        );
        ensure!(!key.empty_auth(), "set the TPMKey password to the card PIN");
        let (public, rest) = Tpm2bPublic::unmarshal(key.public())?;
        ensure!(rest.is_empty(), "trailing public data");
        let (private, rest) = Tpm2bPrivate::unmarshal(key.private())?;
        ensure!(rest.is_empty(), "trailing private data");
        ensure!(
            public.auth_policy.is_empty() && key.policy().is_empty() && key.auth_policy().is_none(),
            "policy authorization is not supported"
        );
        let (material, subkey) = Self::card_public(&public, certificate)?;
        let slot = subkey.slot()?;
        let usage = if slot == Slot::Decrypt {
            TpmaObject::DECRYPT
        } else {
            TpmaObject::SIGN_ENCRYPT
        };
        let attrs = public.object_attributes;
        ensure!(
            attrs.contains(usage | TpmaObject::USER_WITH_AUTH)
                && !attrs.contains(TpmaObject::RESTRICTED)
                && !attrs.contains(TpmaObject::NO_DA),
            "expected an unrestricted {slot} key with dictionary attack protection (--lock)"
        );
        Ok(Self {
            slot,
            attributes: Self::card_attributes(&public, slot)?,
            fingerprint: subkey.fingerprint,
            created: subkey.created,
            public: crate::card::tlv(0x7f49, &material),
            load: Load(TpmLoadCommand {
                handles: [key.parent()],
                in_public: public,
                in_private: private,
            }),
        })
    }

    fn card_public<'a>(
        public: &Tpm2bPublic,
        certificate: &'a [Subkey],
    ) -> Result<(Vec<u8>, &'a Subkey)> {
        Ok(match (&public.parameters, &public.unique) {
            (TpmuPublicParms::Ecc(p), TpmuPublicId::Ecc(q)) => {
                ensure!(p.curve_id == TpmEccCurve::NistP256, "expected a P-256 key");
                let point = [&[4][..], &coordinate(&q.x)?, &coordinate(&q.y)?].concat();
                let oid = [&[8][..], P256].concat();
                (
                    crate::card::tlv(0x86, &point),
                    certificate::find(certificate, &[18, 19], &oid, &point)?,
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
                    certificate::find(certificate, &[1], n, &[1, 0, 1])?,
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
        operation: impl FnOnce(&mut TpmDevice, TpmHandle) -> Result<T>,
    ) -> Result<T> {
        let parent = self.load.0.handles[0].value();
        let parent_type = TpmHt::from_handle(parent);
        let primary = parent_type == Some(TpmHt::Transient) || parent == TpmRh::Owner.value();
        let primary_handle = if primary {
            let command = tpm2_cli::storage_primary_command(TpmRh::Owner);
            let response = device.transmit_authorized(&command, &mut TpmPassword(&[]))?;
            let unmarshaled = response.unmarshal::<TpmCreatePrimaryResponse>();
            match unmarshaled {
                Ok(response) => Some(response.handles[0]),
                Err(err) => {
                    let handle = response
                        .rc()
                        .is_ok_and(|rc| rc == TpmRc::Fmt0(TpmRcBase::Success))
                        .then(|| {
                            response
                                .body()
                                .get(..4)
                                .and_then(|bytes| TpmHandle::unmarshal(bytes).ok())
                                .map(|(handle, _)| handle)
                        })
                        .flatten();
                    if let Some(handle) = handle {
                        let _ = device.flush_context(handle);
                    }
                    return Err(err.into());
                }
            }
        } else {
            ensure!(
                parent_type == Some(TpmHt::Persistent),
                "unsupported TPMKey parent"
            );
            None
        };
        let mut load = self.load.0.clone();
        if let Some(handle) = primary_handle {
            load.handles[0] = handle;
        }
        let load = Load(load);
        match load_and_execute(device, &load.0, operation) {
            Ok(value) => {
                if let Some(handle) = primary_handle {
                    device.flush_context(handle)?;
                }
                Ok(value)
            }
            Err(err) => {
                if let Some(handle) = primary_handle {
                    let _ = device.flush_context(handle);
                }
                Err(err)
            }
        }
    }

    pub fn execute(&self, device: &mut TpmDevice, pin: &[u8], data: &[u8]) -> Result<ApduResponse> {
        let rsa = self.load.0.in_public.object_type == TpmAlgId::Rsa;
        self.with_loaded(device, |device, handle| {
            let mut auth = TpmPassword(pin);
            if self.slot == Slot::Decrypt {
                return if rsa {
                    rsa_decrypt(device, handle, &mut auth, data)
                } else {
                    ecdh(device, handle, &mut auth, data)
                };
            }
            let digest = if rsa {
                data.strip_prefix(SHA256_INFO)
                    .context("expected SHA-256 DigestInfo")?
            } else {
                data
            };
            ensure!(digest.len() == 32, "expected a SHA-256 digest");
            let command = TpmSignCommand {
                handles: [handle],
                digest: Tpm2bDigest::try_from(digest)?,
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
                .transmit_authorized(&command, &mut auth)?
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
    auth: &mut TpmPassword<'_>,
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
        .transmit_authorized(&command, auth)?
        .unmarshal::<TpmRsaDecryptResponse>()?;
    let result = ApduResponse::success(&response.message);
    response.message.as_mut().zeroize();
    Ok(result)
}

fn ecdh(
    device: &mut TpmDevice,
    handle: TpmHandle,
    auth: &mut TpmPassword<'_>,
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
        .transmit_authorized(&command, auth)?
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
