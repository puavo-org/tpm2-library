// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Emulator;
use anyhow::{Context, Result, bail, ensure};
use openssl::sha::sha256;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, str::FromStr};
use tpm2_crypto::TpmHash;
use tpm2_protocol::data::{
    TpmAlgId, TpmCc, TpmEccCurve, TpmRc, TpmRcBase, TpmRcIndex, TpmaAlgorithm, TpmaObject,
    TpmtPublic, TpmuAsymScheme, TpmuPublicParms,
};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    manufacturer: String,
    vendor: String,
    firmware: [u32; 2],
    algorithms: Vec<String>,
    aes_bits: Vec<u16>,
    rsa_bits: Vec<u16>,
    curves: Vec<String>,
    pcr_banks: Vec<String>,
    commands: Vec<String>,
}

pub(crate) struct Profile {
    pub(super) manufacturer: u32,
    pub(super) vendor: [u32; 4],
    pub(super) firmware: [u32; 2],
    pub(super) algorithms: BTreeMap<TpmAlgId, TpmaAlgorithm>,
    pub(super) commands: BTreeMap<TpmCc, u32>,
    pub(super) curve: Option<TpmEccCurve>,
    pub(super) max_digest: usize,
    pub(super) fingerprint: [u8; 32],
}

impl Config {
    fn identifiers<T: Copy + Eq>(
        names: &mut [String],
        prefix: &str,
        values: &[T],
        symbol: impl Fn(T) -> &'static str,
    ) -> Result<Vec<T>> {
        names.sort_unstable();
        let mut ids = Vec::with_capacity(names.len());
        for name in names {
            let id = values
                .iter()
                .copied()
                .find(|&id| symbol(id).strip_prefix(prefix) == Some(name))
                .with_context(|| format!("unknown {prefix}{name}"))?;
            ensure!(ids.last() != Some(&id), "duplicate {prefix}{name}");
            ids.push(id);
        }
        Ok(ids)
    }

    fn validate_algorithms(&mut self) -> Result<BTreeMap<TpmAlgId, TpmaAlgorithm>> {
        use TpmAlgId as A;
        let ids = Self::identifiers(&mut self.algorithms, "TPM_ALG_", A::ALL, A::as_str)?;
        let banks = Self::identifiers(&mut self.pcr_banks, "TPM_ALG_", A::ALL, A::as_str)?;
        ensure!(!banks.is_empty(), "at least one PCR bank is required");
        for bank in &banks {
            ensure!(TpmHash::try_from(*bank).is_ok(), "invalid PCR hash: {bank}");
            ensure!(ids.contains(bank), "PCR bank requires {bank}");
        }
        for required in [A::Hmac, A::KeyedHash, A::Cfb] {
            ensure!(ids.contains(&required), "missing required {required}");
        }
        for (family, scheme) in [
            (A::Ecc, A::Ecdsa),
            (A::Ecc, A::Ecdh),
            (A::Rsa, A::Rsassa),
            (A::Rsa, A::Rsapss),
        ] {
            ensure!(
                ids.contains(&family) == ids.contains(&scheme),
                "{family} and {scheme} must be enabled together"
            );
        }
        ensure!(
            ids.contains(&A::Rsa) || ids.contains(&A::Ecc),
            "expected RSA or ECC"
        );
        ensure!(
            ids.contains(&A::Ecc) != self.curves.is_empty(),
            "curves must match ECC support"
        );
        for (alg, sizes) in [(A::Rsa, &mut self.rsa_bits), (A::Aes, &mut self.aes_bits)] {
            ensure!(
                ids.contains(&alg) != sizes.is_empty(),
                "key sizes must match {alg} support"
            );
            sizes.sort_unstable();
            ensure!(
                !sizes.windows(2).any(|s| s[0] == s[1]),
                "duplicate {alg} key size"
            );
            for size in sizes {
                ensure!(
                    matches!(
                        (alg, *size),
                        (A::Aes, 128 | 192 | 256) | (A::Rsa, 1024 | 2048 | 3072 | 4096)
                    ),
                    "invalid {alg} key size: {size}"
                );
            }
        }
        ensure!(
            self.aes_bits == [128],
            "unsupported cipher: emulator requires AES-128"
        );
        ensure!(
            self.rsa_bits.is_empty() || self.rsa_bits == [2048],
            "unsupported RSA key sizes: emulator supports RSA-2048"
        );
        ensure!(
            banks == [A::Sha256],
            "unsupported PCR allocation: emulator requires one SHA256 bank"
        );
        ids.into_iter()
            .map(|id| Ok((id, Profile::attributes(id)?)))
            .collect()
    }

    fn validate_commands(&mut self) -> Result<BTreeMap<TpmCc, u32>> {
        use TpmCc as C;
        let ids = Self::identifiers(&mut self.commands, "TPM_CC_", C::ALL, C::as_str)?;
        let mut commands = BTreeMap::new();
        for id in ids {
            let &(_, flags) = Emulator::COMMANDS
                .iter()
                .find(|&&(cc, _)| cc == id)
                .with_context(|| format!("unsupported command: {id}"))?;
            commands.insert(id, flags);
        }
        for required in [
            C::Startup,
            C::Shutdown,
            C::SelfTest,
            C::GetCapability,
            C::GetRandom,
            C::PcrRead,
            C::PcrExtend,
        ] {
            ensure!(
                commands.contains_key(&required),
                "emulator requires {required}"
            );
        }
        let objects =
            commands.contains_key(&C::CreatePrimary) || commands.contains_key(&C::LoadExternal);
        if commands.contains_key(&C::ReadPublic) || commands.contains_key(&C::ContextSave) {
            ensure!(
                objects,
                "object commands require CreatePrimary or LoadExternal"
            );
        }
        if commands.contains_key(&C::FlushContext) {
            ensure!(
                objects || commands.contains_key(&C::StartAuthSession),
                "FlushContext requires objects or sessions"
            );
        }
        for &cc in commands.keys() {
            let dependencies: &[C] = match cc {
                C::CreatePrimary | C::LoadExternal => &[C::FlushContext, C::ReadPublic],
                C::StartAuthSession => &[C::FlushContext],
                C::Create | C::EvictControl => &[C::CreatePrimary],
                C::Load => &[C::Create],
                C::Unseal | C::Quote => &[C::Load],
                C::ActivateCredential => &[C::Load, C::PolicySecret],
                C::NvRead => &[C::NvReadPublic],
                C::NvReadPublic => &[C::NvRead],
                C::ContextLoad => &[C::ContextSave],
                C::ContextSave => &[C::ContextLoad],
                C::VerifySignature => &[C::LoadExternal],
                C::PolicyAuthorize => &[C::StartAuthSession, C::VerifySignature],
                C::PolicyAuthValue
                | C::PolicyCommandCode
                | C::PolicyGetDigest
                | C::PolicyOr
                | C::PolicyPassword
                | C::PolicyPcr
                | C::PolicyRestart
                | C::PolicySecret => &[C::StartAuthSession],
                _ => &[],
            };
            for dep in dependencies {
                ensure!(commands.contains_key(dep), "{cc} requires {dep}");
            }
        }
        Ok(commands)
    }
}

impl FromStr for Profile {
    type Err = anyhow::Error;

    fn from_str(json: &str) -> Result<Self> {
        ensure!(json.len() <= 16 * 1024, "profile exceeds 16 KiB");
        ensure!(
            json.trim_start().starts_with('{'),
            "expected a JSON profile object"
        );
        let mut config: Config = serde_json::from_str(json).context("invalid chip profile")?;
        for (name, value) in [
            ("manufacturer", &config.manufacturer),
            ("vendor", &config.vendor),
        ] {
            ensure!(
                !value.trim().is_empty() && value.bytes().all(|b| matches!(b, b' '..=b'~')),
                "{name} must be printable ASCII"
            );
        }
        let manufacturer = u32::from_be_bytes(
            config
                .manufacturer
                .as_bytes()
                .try_into()
                .context("manufacturer must be four bytes")?,
        );
        let mut vendor = [[0; 4]; 4];
        vendor
            .as_flattened_mut()
            .get_mut(..config.vendor.len())
            .context("vendor exceeds 16 bytes")?
            .copy_from_slice(config.vendor.as_bytes());
        let algorithms = config.validate_algorithms()?;
        let curves = Config::identifiers(
            &mut config.curves,
            "TPM_ECC_",
            TpmEccCurve::ALL,
            TpmEccCurve::as_str,
        )?;
        ensure!(
            curves.is_empty() || curves == [TpmEccCurve::NistP256],
            "unsupported curves: emulator supports NIST_P256"
        );
        let commands = config.validate_commands()?;
        let max_digest = algorithms
            .keys()
            .filter_map(|&id| TpmHash::try_from(id).ok())
            .map(|hash| hash.size())
            .max()
            .context("missing hash algorithm")?;
        Ok(Self {
            manufacturer,
            vendor: vendor.map(u32::from_be_bytes),
            firmware: config.firmware,
            algorithms,
            commands,
            curve: curves.first().copied(),
            max_digest,
            fingerprint: sha256(&serde_json::to_vec(&config)?),
        })
    }
}

impl Profile {
    pub(super) fn check_provisioning(&self) -> Result<()> {
        for cc in [TpmCc::CreatePrimary, TpmCc::PolicySecret, TpmCc::NvRead] {
            ensure!(
                self.commands.contains_key(&cc),
                "EK provisioning requires {cc}"
            );
        }
        Ok(())
    }
    fn attributes(id: TpmAlgId) -> Result<TpmaAlgorithm> {
        use TpmAlgId as A;
        use TpmaAlgorithm as F;
        Ok(match id {
            A::Rsa | A::Ecc => F::ASYMMETRIC | F::OBJECT,
            A::Sha1 | A::Sha256 | A::Sha384 | A::Sha512 => F::HASH,
            A::Hmac => F::HASH | F::SIGNING,
            A::Aes => F::SYMMETRIC,
            A::KeyedHash => F::HASH | F::OBJECT | F::SIGNING | F::ENCRYPTING,
            A::Ecdsa | A::Rsassa | A::Rsapss => F::ASYMMETRIC | F::SIGNING,
            A::Ecdh => F::ASYMMETRIC | F::METHOD,
            A::Cfb => F::SYMMETRIC | F::ENCRYPTING,
            _ => bail!("unsupported algorithm: {id}"),
        })
    }

    pub(super) fn hash(&self, id: TpmAlgId, parameter: u8) -> Result<TpmHash, TpmRc> {
        if !self.algorithms.contains_key(&id) {
            return Err(Emulator::indexed(
                TpmRcBase::Hash,
                TpmRcIndex::Parameter(parameter),
            ));
        }
        Emulator::hash(id, parameter)
    }

    pub(super) fn check_public(&self, public: &TpmtPublic) -> Result<(), TpmRc> {
        if !self.algorithms.contains_key(&public.object_type) {
            return Err(Emulator::indexed(TpmRcBase::Type, TpmRcIndex::Parameter(2)));
        }
        self.hash(public.name_alg, 2)?;
        if public
            .object_attributes
            .contains(TpmaObject::DECRYPT | TpmaObject::ADMIN_WITH_POLICY)
            && !self.commands.contains_key(&TpmCc::PolicySecret)
        {
            return Err(Emulator::indexed(
                TpmRcBase::Attributes,
                TpmRcIndex::Parameter(2),
            ));
        }
        let details = match &public.parameters {
            TpmuPublicParms::Ecc(params) => params.scheme.details,
            TpmuPublicParms::Rsa(params) => params.scheme.details,
            _ => return Ok(()),
        };
        let hash_alg = match details {
            TpmuAsymScheme::Hash(scheme) => scheme.hash_alg,
            TpmuAsymScheme::Ecdaa(scheme) => scheme.hash_alg,
            TpmuAsymScheme::Null => return Ok(()),
        };
        self.hash(hash_alg, 2)?;
        Ok(())
    }
}
