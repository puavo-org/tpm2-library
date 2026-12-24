// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::certificate::{self, Subkey};
use anyhow::{Context, Result, bail, ensure};
use std::{fs::File, io::Read, path::Path};
use tpm2_device::{TpmDevice, TpmPassword};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::TpmHandle,
    data::{
        Tpm2bData, Tpm2bDigest, Tpm2bEccPoint, Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic,
        Tpm2bSensitiveCreate, TpmAlgId, TpmEccCurve, TpmHt, TpmRh, TpmSt, TpmaObject,
        TpmlPcrSelection, TpmsEccPoint, TpmsSchemeHash, TpmtRsaDecrypt, TpmtSigScheme,
        TpmtSymDefObject, TpmtTkHashcheck, TpmuPublicId, TpmuPublicParms, TpmuSigScheme,
        TpmuSignature,
    },
    frame::{
        TpmCreatePrimaryCommand, TpmCreatePrimaryResponse, TpmEcdhZGenCommand, TpmEcdhZGenResponse,
        TpmImportCommand, TpmImportResponse, TpmLoadCommand, TpmLoadResponse, TpmRsaDecryptCommand,
        TpmRsaDecryptResponse, TpmSignCommand, TpmSignResponse,
    },
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Sign,
    Decrypt,
    Authenticate,
}

const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const SHA256_INFO: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 0x20,
];

pub struct Key {
    pub attributes: Vec<u8>,
    pub fingerprint: [u8; 20],
    pub created: [u8; 4],
    pub public: Vec<u8>,
    seed: Option<Tpm2bEncryptedSecret>,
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
    pub fn read(path: &Path, slot: Slot, certificate: &[Subkey]) -> Result<Self> {
        let file = File::open(path)?;
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 65536, "TPMKey exceeds 64 KiB");
        let key = if bytes.starts_with(b"-----BEGIN") {
            TpmKeyFile::from_pem(&bytes)?
        } else {
            TpmKeyFile::from_der(&bytes)?
        };
        ensure!(
            matches!(key.kind(), TpmKeyType::Loadable | TpmKeyType::Importable)
                && !key.rsa_parent(),
            "expected a loadable or importable TPMKey under an ECC parent"
        );
        ensure!(!key.empty_auth(), "set the TPMKey password to the card PIN");
        let (public, rest) = Tpm2bPublic::unmarshal(key.public())?;
        ensure!(rest.is_empty(), "trailing public data");
        let (private, rest) = Tpm2bPrivate::unmarshal(key.private())?;
        ensure!(rest.is_empty(), "trailing private data");
        let seed = if let Some(secret) = key.secret() {
            let (seed, rest) = Tpm2bEncryptedSecret::unmarshal(secret)?;
            ensure!(rest.is_empty(), "trailing encrypted seed data");
            Some(seed)
        } else {
            None
        };
        let attrs = public.object_attributes;
        let decrypt = slot == Slot::Decrypt;
        let usage = if decrypt {
            TpmaObject::DECRYPT
        } else {
            TpmaObject::SIGN_ENCRYPT
        };
        ensure!(
            attrs.contains(usage | TpmaObject::USER_WITH_AUTH)
                && !attrs.contains(TpmaObject::RESTRICTED)
                && !attrs.contains(TpmaObject::NO_DA),
            "expected an unrestricted key with the selected usage and dictionary attack protection (--lock)"
        );
        ensure!(
            public.auth_policy.is_empty() && key.policy().is_empty() && key.auth_policy().is_none(),
            "policy authorization is not supported"
        );
        let (attributes, material, subkey) = Self::card_public(&public, slot, certificate)?;
        Ok(Self {
            attributes,
            fingerprint: subkey.fingerprint,
            created: subkey.created,
            public: crate::card::tlv(0x7f49, &material),
            seed,
            load: TpmLoadCommand {
                handles: [key.parent()],
                in_public: public,
                in_private: private,
            },
        })
    }

    fn card_public<'a>(
        public: &Tpm2bPublic,
        slot: Slot,
        certificate: &'a [Subkey],
    ) -> Result<(Vec<u8>, Vec<u8>, &'a Subkey)> {
        let decrypt = slot == Slot::Decrypt;
        Ok(match (&public.parameters, &public.unique) {
            (TpmuPublicParms::Ecc(p), TpmuPublicId::Ecc(q)) => {
                let scheme = if decrypt {
                    TpmAlgId::Ecdh
                } else {
                    TpmAlgId::Ecdsa
                };
                ensure!(
                    p.curve_id == TpmEccCurve::NistP256
                        && (p.scheme.scheme == scheme || p.scheme.scheme == TpmAlgId::Null),
                    "expected P-256 {scheme:?}"
                );
                let algorithm = if decrypt { 18 } else { 19 };
                let point = [&[4][..], &coordinate(&q.x)?, &coordinate(&q.y)?].concat();
                let oid = [&[8][..], P256].concat();
                (
                    [&[algorithm][..], P256].concat(),
                    crate::card::tlv(0x86, &point),
                    certificate::find(certificate, slot, algorithm, &oid, &point)?,
                )
            }
            (TpmuPublicParms::Rsa(p), TpmuPublicId::Rsa(n)) => {
                let scheme = if decrypt {
                    TpmAlgId::Rsaes
                } else {
                    TpmAlgId::Rsassa
                };
                let bits = p.key_bits.value();
                ensure!(
                    (p.scheme.scheme == scheme || p.scheme.scheme == TpmAlgId::Null)
                        && matches!(bits, 2048 | 3072 | 4096)
                        && n.len() * 8 == usize::from(bits)
                        && n[0] >= 128
                        && matches!(p.exponent.value(), 0 | 65537),
                    "unsupported RSA key for {scheme:?}"
                );
                let [hi, lo] = bits.to_be_bytes();
                (
                    vec![1, hi, lo, 0, 32, 0],
                    [
                        crate::card::tlv(0x81, n),
                        crate::card::tlv(0x82, &[1, 0, 1]),
                    ]
                    .concat(),
                    certificate::find(certificate, slot, 1, n, &[1, 0, 1])?,
                )
            }
            _ => bail!("expected a P-256 or RSA key"),
        })
    }

    pub fn with_loaded<T>(
        &mut self,
        device: &mut TpmDevice,
        operation: impl FnOnce(&mut TpmDevice, TpmHandle) -> Result<T>,
    ) -> Result<T> {
        let mut load = self.load.clone();
        let parent = load.handles[0].value();
        let transient = parent >> 24 == TpmHt::Transient.first_handle() >> 24;
        let primary = transient || parent == TpmRh::Owner.value();
        if primary {
            let command = TpmCreatePrimaryCommand {
                handles: [TpmHandle::new(TpmRh::Owner.value())],
                in_public: Tpm2bPublic {
                    inner: tpm2_cli::storage_primary_template(),
                },
                in_sensitive: Tpm2bSensitiveCreate::default(),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            };
            load.handles = device
                .transmit_authorized(&command, &mut TpmPassword(&[]))?
                .unmarshal::<TpmCreatePrimaryResponse>()?
                .handles;
        } else {
            ensure!(
                parent >> 24 == TpmHt::Persistent.first_handle() >> 24,
                "unsupported TPMKey parent"
            );
        }
        let result = (|| {
            if let Some(seed) = self.seed {
                let import = TpmImportCommand {
                    handles: load.handles,
                    encryption_key: Tpm2bData::default(),
                    object_public: load.in_public.clone(),
                    duplicate: load.in_private,
                    in_sym_seed: seed,
                    symmetric_alg: TpmtSymDefObject::default(),
                };
                load.in_private = device
                    .transmit_authorized(&import, &mut TpmPassword(&[]))?
                    .unmarshal::<TpmImportResponse>()?
                    .out_private;
                self.load.in_private = load.in_private;
                self.seed = None;
            }
            let [handle] = device
                .transmit_authorized(&load, &mut TpmPassword(&[]))?
                .unmarshal::<TpmLoadResponse>()?
                .handles;
            let result = operation(device, handle);
            device.flush_context(handle)?;
            result
        })();
        if primary {
            device.flush_context(load.handles[0])?;
        }
        result
    }

    pub fn execute(
        &mut self,
        device: &mut TpmDevice,
        slot: Slot,
        pin: &[u8],
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let rsa = self.attributes[0] == 1;
        self.with_loaded(device, |device, handle| {
            let mut auth = TpmPassword(pin);
            if slot == Slot::Decrypt {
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
                        hash_alg: TpmAlgId::Sha256,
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
            Ok(Zeroizing::new(match response.signature.signature {
                TpmuSignature::Ecdsa(s) if !rsa && s.hash == TpmAlgId::Sha256 => {
                    [coordinate(&s.signature_r)?, coordinate(&s.signature_s)?].concat()
                }
                TpmuSignature::Rsassa(s) if rsa && s.hash == TpmAlgId::Sha256 => s.sig.to_vec(),
                _ => bail!("unexpected TPM signature"),
            }))
        })
    }
}

fn rsa_decrypt(
    device: &mut TpmDevice,
    handle: TpmHandle,
    auth: &mut TpmPassword<'_>,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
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
    let result = Zeroizing::new(response.message.to_vec());
    response.message.as_mut().zeroize();
    Ok(result)
}

fn ecdh(
    device: &mut TpmDevice,
    handle: TpmHandle,
    auth: &mut TpmPassword<'_>,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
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
        let bytes = Zeroizing::new(x.to_vec());
        x.zeroize();
        bytes
    });
    response.out_point.inner.x.as_mut().zeroize();
    response.out_point.inner.y.as_mut().zeroize();
    result
}
