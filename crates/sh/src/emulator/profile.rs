// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Emulator;
use anyhow::{Context, Result, bail, ensure};
use kdl::{KdlDocument, KdlEntry, KdlError, KdlNode};
use openssl::sha::Sha256;
use std::{collections::BTreeMap, fmt::Display, fs::File, io::Read, path::Path, str::FromStr};
use tpm2_crypto::TpmHash;
use tpm2_protocol::data::{
    TpmAlgId, TpmCc, TpmEccCurve, TpmRc, TpmRcBase, TpmRcIndex, TpmaAlgorithm, TpmaCc, TpmaObject,
    TpmtPublic, TpmuAsymScheme, TpmuPublicParms,
};

pub(crate) struct Profile {
    pub(super) manufacturer: u32,
    pub(super) vendor: [u32; 4],
    pub(super) firmware: [u32; 2],
    pub(super) algorithms: BTreeMap<TpmAlgId, TpmaAlgorithm>,
    pub(super) commands: BTreeMap<TpmCc, TpmaCc>,
    pub(super) max_digest: usize,
}

struct Parser<'a> {
    text: &'a str,
}

impl Parser<'_> {
    fn position(&self, offset: usize) -> String {
        let before = self.text.get(..offset).unwrap_or(self.text);
        let line = before.matches('\n').count() + 1;
        let last_line = before.rsplit_once('\n').map_or(before, |(_, tail)| tail);
        let column = last_line.chars().count() + 1;
        format!("line {line}, column {column}")
    }

    fn syntax(&self, error: KdlError) -> anyhow::Error {
        let Some(diagnostic) = error.diagnostics.first().cloned() else {
            return error.into();
        };
        let position = self.position(diagnostic.span.offset());
        anyhow::Error::new(diagnostic).context(position)
    }

    fn within<T>(&self, node: &KdlNode, check: impl FnOnce() -> Result<T>) -> Result<T> {
        check().with_context(|| self.position(node.span().offset()))
    }

    fn select<'d, const N: usize>(
        &self,
        nodes: &'d [KdlNode],
        names: [&str; N],
    ) -> Result<[Option<&'d KdlNode>; N]> {
        let mut found = [None; N];
        for node in nodes {
            self.within(node, || {
                let name = node.name().value();
                let slot = names
                    .iter()
                    .position(|&known| known == name)
                    .with_context(|| format!("unknown node {name}"))?;
                ensure!(found[slot].replace(node).is_none(), "duplicate {name}");
                Ok(())
            })?;
        }
        Ok(found)
    }

    fn section(node: &KdlNode) -> Result<&[KdlNode]> {
        let name = node.name().value();
        ensure!(
            node.ty().is_none() && node.entries().is_empty(),
            "{name} takes only a block"
        );
        node.children()
            .map(KdlDocument::nodes)
            .with_context(|| format!("{name} requires a block"))
    }

    fn arguments(node: &KdlNode) -> Result<&[KdlEntry]> {
        let name = node.name().value();
        ensure!(
            node.ty().is_none() && node.children().is_none(),
            "{name} takes only arguments"
        );
        node.entries()
            .iter()
            .try_for_each(|entry| {
                ensure!(
                    entry.name().is_none() && entry.ty().is_none(),
                    "{name} takes only positional arguments"
                );
                Ok(())
            })
            .map(|()| node.entries())
    }

    fn ascii_bytes(node: &KdlNode) -> Result<&[u8]> {
        let name = node.name().value();
        let value = match Self::arguments(node)? {
            [entry] => entry.value().as_string(),
            _ => None,
        }
        .with_context(|| format!("{name} requires one string"))?;
        ensure!(
            !value.trim().is_empty() && value.bytes().all(|b| matches!(b, b' '..=b'~')),
            "{name} must be printable ASCII"
        );
        Ok(value.as_bytes())
    }

    fn firmware_word(entry: &KdlEntry) -> Result<u32> {
        let value = entry.value();
        value
            .as_integer()
            .and_then(|integer| u32::try_from(integer).ok())
            .with_context(|| format!("invalid integer {value}"))
    }

    fn identifier<T: Copy>(
        node: &KdlNode,
        prefix: &str,
        values: &[T],
        symbol: impl Fn(T) -> &'static str,
    ) -> Result<T> {
        let name = node.name().value();
        values
            .iter()
            .copied()
            .find(|&id| symbol(id).strip_prefix(prefix) == Some(name))
            .with_context(|| format!("unknown {prefix}{name}"))
    }

    fn properties(&self, node: &KdlNode) -> Result<(u32, [u32; 4], [u32; 2])> {
        let children = self.within(node, || Self::section(node))?;
        let [manufacturer, vendor, firmware] = self.select(
            children,
            ["manufacturer", "vendor-string", "firmware-version"],
        )?;
        let manufacturer = manufacturer.context("missing manufacturer")?;
        let vendor = vendor.context("missing vendor-string")?;
        let firmware = firmware.context("missing firmware-version")?;
        let manufacturer = self.within(manufacturer, || {
            let bytes = Self::ascii_bytes(manufacturer)?
                .try_into()
                .ok()
                .context("manufacturer must be four bytes")?;
            Ok(u32::from_be_bytes(bytes))
        })?;
        let vendor = self.within(vendor, || {
            let bytes = Self::ascii_bytes(vendor)?;
            let mut words = [[0; 4]; 4];
            words
                .as_flattened_mut()
                .get_mut(..bytes.len())
                .context("vendor-string exceeds 16 bytes")?
                .copy_from_slice(bytes);
            Ok(words.map(u32::from_be_bytes))
        })?;
        let firmware = self.within(firmware, || {
            let [high, low] = Self::arguments(firmware)? else {
                bail!("firmware-version requires two 32-bit words");
            };
            Ok([Self::firmware_word(high)?, Self::firmware_word(low)?])
        })?;
        Ok((manufacturer, vendor, firmware))
    }

    fn baseline<K: Copy + Ord, V>(
        ids: &[K],
        attributes: impl Fn(K) -> Result<V>,
    ) -> Result<BTreeMap<K, V>> {
        ids.iter().map(|&id| Ok((id, attributes(id)?))).collect()
    }

    fn algorithms(&self, node: &KdlNode) -> Result<BTreeMap<TpmAlgId, TpmaAlgorithm>> {
        use TpmAlgId as A;
        let children = self.within(node, || Self::section(node))?;
        let mut algorithms = Self::baseline(Profile::BASELINE_ALGORITHMS, Profile::attributes)?;
        for child in children {
            self.within(child, || {
                let id = Self::identifier(child, "TPM_ALG_", A::ALL, A::as_str)?;
                ensure!(
                    !Profile::BASELINE_ALGORITHMS.contains(&id),
                    "{id} is implied"
                );
                let attributes = Profile::attributes(id)?;
                ensure!(
                    Self::arguments(child)?.is_empty(),
                    "{id} takes no arguments"
                );
                ensure!(
                    algorithms.insert(id, attributes).is_none(),
                    "duplicate {id}"
                );
                Ok(())
            })?;
        }
        self.within(node, || {
            Self::check_dependencies(&algorithms, Profile::ALGORITHMS)?;
            ensure!(
                algorithms.contains_key(&A::Rsa) || algorithms.contains_key(&A::Ecc),
                "expected RSA or ECC"
            );
            Ok(())
        })?;
        Ok(algorithms)
    }

    fn check_dependencies<K: Ord + Display, V>(
        enabled: &BTreeMap<K, V>,
        table: &[(K, V, &[K])],
    ) -> Result<()> {
        for (id, _, dependencies) in table {
            if !enabled.contains_key(id) {
                continue;
            }
            for dep in *dependencies {
                ensure!(enabled.contains_key(dep), "{id} requires {dep}");
            }
        }
        Ok(())
    }

    fn commands(&self, node: &KdlNode) -> Result<BTreeMap<TpmCc, TpmaCc>> {
        use TpmCc as C;
        let attributes = |id: TpmCc| {
            Emulator::COMMANDS
                .iter()
                .find(|&&(cc, ..)| cc == id)
                .map(|&(_, attributes, _)| attributes)
                .with_context(|| format!("unsupported command: {id}"))
        };
        let children = self.within(node, || Self::section(node))?;
        let mut commands = Self::baseline(Profile::BASELINE_COMMANDS, attributes)?;
        for child in children {
            self.within(child, || {
                let id = Self::identifier(child, "TPM_CC_", C::ALL, C::as_str)?;
                ensure!(!Profile::BASELINE_COMMANDS.contains(&id), "{id} is implied");
                ensure!(
                    Self::arguments(child)?.is_empty(),
                    "{id} takes no arguments"
                );
                ensure!(
                    commands.insert(id, attributes(id)?).is_none(),
                    "duplicate {id}"
                );
                Ok(())
            })?;
        }
        self.within(node, || {
            let enabled = |cc| commands.contains_key(&cc);
            let objects = enabled(C::CreatePrimary) || enabled(C::LoadExternal);
            if enabled(C::ReadPublic) || enabled(C::ContextSave) {
                ensure!(
                    objects,
                    "object commands require CreatePrimary or LoadExternal"
                );
            }
            if enabled(C::FlushContext) {
                ensure!(
                    objects || enabled(C::StartAuthSession),
                    "FlushContext requires objects or sessions"
                );
            }
            Self::check_dependencies(&commands, Emulator::COMMANDS)
        })?;
        Ok(commands)
    }

    fn profile(&self, document: &KdlDocument) -> Result<Profile> {
        let [properties, algorithms, commands] =
            self.select(document.nodes(), ["properties", "algorithms", "commands"])?;
        let (manufacturer, vendor, firmware) =
            self.properties(properties.context("missing properties")?)?;
        let algorithms = self.algorithms(algorithms.context("missing algorithms")?)?;
        let commands = self.commands(commands.context("missing commands")?)?;
        let max_digest = algorithms
            .keys()
            .filter_map(|&id| TpmHash::try_from(id).ok())
            .map(|hash| hash.size())
            .max()
            .context("missing hash algorithm")?;
        Ok(Profile {
            manufacturer,
            vendor,
            firmware,
            algorithms,
            commands,
            max_digest,
        })
    }
}

impl FromStr for Profile {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.len() <= Self::MAX_SIZE, "profile exceeds 16 KiB");
        let parser = Parser { text };
        let document = text
            .parse::<KdlDocument>()
            .map_err(|error| parser.syntax(error))?;
        parser.profile(&document)
    }
}

impl Profile {
    const MAX_SIZE: usize = 16 * 1024;
    const ALGORITHMS: &[(TpmAlgId, TpmaAlgorithm, &[TpmAlgId])] = {
        use TpmAlgId as A;
        use TpmaAlgorithm as F;
        const ASYM_OBJECT: TpmaAlgorithm = F::ASYMMETRIC.union(F::OBJECT);
        const SIGNING: TpmaAlgorithm = F::ASYMMETRIC.union(F::SIGNING);
        &[
            (A::Rsa, ASYM_OBJECT, &[A::Rsassa, A::Rsapss]),
            (A::Sha1, F::HASH, &[]),
            (A::Hmac, F::HASH.union(F::SIGNING), &[]),
            (A::Aes, F::SYMMETRIC, &[]),
            (
                A::KeyedHash,
                F::HASH
                    .union(F::OBJECT)
                    .union(F::SIGNING)
                    .union(F::ENCRYPTING),
                &[],
            ),
            (A::Sha256, F::HASH, &[]),
            (A::Sha384, F::HASH, &[]),
            (A::Sha512, F::HASH, &[]),
            (A::Rsassa, SIGNING, &[A::Rsa]),
            (A::Rsapss, SIGNING, &[A::Rsa]),
            (A::Ecdsa, SIGNING, &[A::Ecc]),
            (A::Ecdh, F::ASYMMETRIC.union(F::METHOD), &[A::Ecc]),
            (A::Ecc, ASYM_OBJECT, &[A::Ecdsa, A::Ecdh]),
            (A::Cfb, F::SYMMETRIC.union(F::ENCRYPTING), &[]),
        ]
    };
    const BASELINE_ALGORITHMS: &[TpmAlgId] = &[
        TpmAlgId::Hmac,
        TpmAlgId::KeyedHash,
        TpmAlgId::Aes,
        TpmAlgId::Cfb,
        TpmAlgId::Sha256,
    ];
    const BASELINE_COMMANDS: &[TpmCc] = &[
        TpmCc::Startup,
        TpmCc::Shutdown,
        TpmCc::SelfTest,
        TpmCc::GetCapability,
        TpmCc::GetRandom,
        TpmCc::PcrRead,
        TpmCc::PcrExtend,
    ];

    pub(crate) fn read(path: &Path) -> Result<Self> {
        let mut text = String::new();
        File::open(path)
            .and_then(|file| {
                file.take(Self::MAX_SIZE as u64 + 1)
                    .read_to_string(&mut text)
            })
            .with_context(|| format!("cannot read {}", path.display()))?;
        text.parse()
            .with_context(|| format!("invalid profile {}", path.display()))
    }

    pub(super) fn curve(&self) -> Option<TpmEccCurve> {
        self.algorithms
            .contains_key(&TpmAlgId::Ecc)
            .then_some(TpmEccCurve::NistP256)
    }

    pub(super) fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.manufacturer.to_be_bytes());
        for word in self.vendor.iter().chain(&self.firmware) {
            hasher.update(&word.to_be_bytes());
        }
        hasher.update(&(self.algorithms.len() as u64).to_be_bytes());
        for id in self.algorithms.keys() {
            hasher.update(&id.value().to_be_bytes());
        }
        if let Some(curve) = self.curve() {
            hasher.update(&curve.value().to_be_bytes());
        }
        hasher.update(&(self.commands.len() as u64).to_be_bytes());
        for cc in self.commands.keys() {
            hasher.update(&cc.value().to_be_bytes());
        }
        hasher.finish()
    }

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
        Self::ALGORITHMS
            .iter()
            .find(|&&(alg, ..)| alg == id)
            .map(|&(_, attributes, _)| attributes)
            .with_context(|| format!("unsupported algorithm: {id}"))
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
