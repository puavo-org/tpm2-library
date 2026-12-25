// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{cli::Task, error::device_err, task::TaskContext};
use anyhow::{Result, anyhow};
use argh::FromArgs;
use std::collections::HashSet;
use tpm2_crypto::{TpmEllipticCurve, TpmHash};
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_protocol::{
    basic::TpmUint16,
    data::{
        TpmAlgId, TpmRc, TpmRcBase, TpmsKeyedhashParms, TpmsRsaParms, TpmsSchemeHash,
        TpmsSchemeXor, TpmtKeyedhashScheme, TpmtPublicParms, TpmuKeyedhashScheme, TpmuPublicParms,
    },
    frame::TpmTestParmsCommand,
};

const RSA_KEY_SIZES: [u16; 3] = [2048, 3072, 4096];

/// List supported algorithms.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "algorithm", help_triggers("-h", "--help", "help"))]
pub struct Algorithm {}

impl Algorithm {
    /// Checks if the TPM supports a given set of RSA parameters.
    fn test_rsa_parms(device: &mut TpmDevice, key_bits: u16) -> Result<(), TpmDeviceError> {
        let key_bits = TpmUint16::new(key_bits);
        let cmd = TpmTestParmsCommand {
            parameters: TpmtPublicParms {
                object_type: TpmAlgId::Rsa,
                parameters: TpmuPublicParms::Rsa(TpmsRsaParms {
                    key_bits,
                    ..Default::default()
                }),
            },
            handles: [],
        };
        device.transmit(&cmd, &[]).map(|_| ())
    }

    /// Checks if the TPM supports a given set of KeyedHash parameters.
    fn test_keyedhash_parms(
        device: &mut TpmDevice,
        scheme: TpmAlgId,
        hash_alg: TpmAlgId,
    ) -> Result<()> {
        let details = match scheme {
            TpmAlgId::Null => TpmuKeyedhashScheme::Null,
            TpmAlgId::Hmac => TpmuKeyedhashScheme::Hmac(TpmsSchemeHash { hash_alg }),
            TpmAlgId::Xor => TpmuKeyedhashScheme::Xor(TpmsSchemeXor {
                hash_alg,
                kdf: TpmAlgId::Kdf1Sp800_108,
            }),
            _ => return Err(anyhow!("invalid algorithm: {scheme:?}")),
        };

        let cmd = TpmTestParmsCommand {
            parameters: TpmtPublicParms {
                object_type: TpmAlgId::KeyedHash,
                parameters: TpmuPublicParms::KeyedHash(TpmsKeyedhashParms {
                    scheme: TpmtKeyedhashScheme { scheme, details },
                }),
            },
            handles: [],
        };
        device.transmit(&cmd, &[]).map(|_| ()).map_err(device_err)
    }

    fn push_asym_forms(
        results: &mut Vec<String>,
        prefix: String,
        schemes: &[(&str, TpmAlgId)],
        all_algs: &HashSet<TpmAlgId>,
    ) {
        results.push(format!("{prefix}:null"));
        for (name, alg) in schemes {
            if all_algs.contains(alg) {
                results.push(format!("{prefix}:{name}"));
            }
        }
        results.push(prefix);
    }

    fn fetch_rsa_algs(
        device: &mut TpmDevice,
        name_algs: &[TpmHash],
        all_algs: &HashSet<TpmAlgId>,
        results: &mut Vec<String>,
    ) -> Result<bool> {
        const RSA_SCHEMES: [(&str, TpmAlgId); 4] = [
            ("rsassa", TpmAlgId::Rsassa),
            ("rsapss", TpmAlgId::Rsapss),
            ("rsaes", TpmAlgId::Rsaes),
            ("oaep", TpmAlgId::Oaep),
        ];
        for bits in RSA_KEY_SIZES {
            match Self::test_rsa_parms(device, bits) {
                Ok(()) => {}
                Err(TpmDeviceError::TpmRc(rc)) if rc.base() == TpmRcBase::Value => continue,
                Err(TpmDeviceError::TpmRc(TpmRc::Fmt0(TpmRcBase::CommandCode))) => {
                    log::warn!(
                        "TPM lacks TestParms; omitting unverified RSA and keyed-hash templates"
                    );
                    return Ok(false);
                }
                Err(e) => return Err(device_err(e)),
            }
            for hash in name_algs {
                Self::push_asym_forms(
                    results,
                    format!("rsa-{bits}:{hash}"),
                    &RSA_SCHEMES,
                    all_algs,
                );
            }
        }
        Ok(true)
    }

    fn fetch_ecc_algs(
        device: &mut TpmDevice,
        name_algs: &[TpmHash],
        all_algs: &HashSet<TpmAlgId>,
        results: &mut Vec<String>,
    ) -> Result<()> {
        const ECC_SCHEMES: [(&str, TpmAlgId); 6] = [
            ("ecdsa", TpmAlgId::Ecdsa),
            ("ecdh", TpmAlgId::Ecdh),
            ("ecdaa", TpmAlgId::Ecdaa),
            ("ecschnorr", TpmAlgId::Ecschnorr),
            ("sm2", TpmAlgId::Sm2),
            ("ecmqv", TpmAlgId::Ecmqv),
        ];
        for curve_id in device.fetch_ecc_curves().map_err(device_err)? {
            let Ok(curve) = TpmEllipticCurve::try_from(curve_id) else {
                continue;
            };
            for hash in name_algs {
                Self::push_asym_forms(
                    results,
                    format!("ecc-{curve}:{hash}"),
                    &ECC_SCHEMES,
                    all_algs,
                );
            }
        }
        Ok(())
    }

    fn fetch_keyedhash_algs(
        device: &mut TpmDevice,
        name_algs: &[TpmHash],
        results: &mut Vec<String>,
    ) {
        if Self::test_keyedhash_parms(device, TpmAlgId::Null, TpmAlgId::Null).is_ok() {
            for hash in name_algs {
                results.push(format!("keyedhash-null:{hash}"));
            }
        }
        for &hash in name_algs {
            for (name, scheme) in [("hmac", TpmAlgId::Hmac), ("xor", TpmAlgId::Xor)] {
                if Self::test_keyedhash_parms(device, scheme, hash.into()).is_ok() {
                    results.push(format!("keyedhash-{name}:{hash}"));
                }
            }
        }
    }

    fn fetch_key_algorithms(device: &mut TpmDevice) -> Result<Vec<String>> {
        let mut results: Vec<String> = Vec::new();
        let all_alg_props = device.fetch_algorithm_properties().map_err(device_err)?;
        let all_algs: HashSet<TpmAlgId> = all_alg_props.into_iter().map(|p| p.alg).collect();

        let name_algs: Vec<_> = [TpmHash::Sha256, TpmHash::Sha384, TpmHash::Sha512]
            .into_iter()
            .filter(|&hash| all_algs.contains(&hash.into()))
            .collect();

        let test_parms_available = !all_algs.contains(&TpmAlgId::Rsa)
            || Self::fetch_rsa_algs(device, &name_algs, &all_algs, &mut results)?;

        if all_algs.contains(&TpmAlgId::Ecc) {
            Self::fetch_ecc_algs(device, &name_algs, &all_algs, &mut results)?;
        }

        if test_parms_available && all_algs.contains(&TpmAlgId::KeyedHash) {
            Self::fetch_keyedhash_algs(device, &name_algs, &mut results);
        }
        Ok(results)
    }
}

impl Task for Algorithm {
    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, _) = context.parts()?;
        let mut results = Self::fetch_key_algorithms(device)?;
        results.sort_unstable();
        for alg in results {
            writeln!(writer, "{alg}")?;
        }
        Ok(())
    }
}
