// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, KeyKind, Object, ObjectStore, Primary, PrimaryId};
use crate::{command::storage_primary_template, io::write_object};
use anyhow::{Context, Result, anyhow, ensure};
use openssl::{nid::Nid, pkey::PKey, sha::sha256};
use std::{io::Read, rc::Rc};
use tpm2_protocol::{TpmUnmarshal, constant::MAX_BUFFER_SIZE, data::TpmRh};
use zeroize::Zeroizing;

impl ObjectStore {
    pub(in crate::emulator) const MAX_STATE: usize = 48 * 1024;
    const LEGACY_HEADER: &[u8] = b"TPM2SH\0\x01";
    const TEMPLATE_HEADER: &[u8] = b"TPM2SH\0\x02";
    const HEADER: &[u8] = b"TPM2SH\0\x03";
    const HIERARCHIES: [TpmRh; 3] = [TpmRh::Owner, TpmRh::Endorsement, TpmRh::Platform];

    pub(in crate::emulator) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(Self::MAX_STATE));
        if let Some(proof) = &self.verification_proof {
            bytes.extend_from_slice(Self::HEADER);
            bytes.extend_from_slice(proof.as_ref());
        } else {
            bytes.extend_from_slice(Self::TEMPLATE_HEADER);
        }
        let primaries = self
            .primaries
            .values()
            .filter(|p| p.id.hierarchy != TpmRh::Null);
        bytes.push(u8::try_from(primaries.clone().count())?);
        for primary in primaries {
            bytes.extend(primary.id.hierarchy.value().to_be_bytes());
            let template = primary
                .id
                .template()
                .map_err(|rc| anyhow!("invalid primary: {rc}"))?;
            bytes.extend(write_object(&template)?);
            let key = Zeroizing::new(primary.key.private_key_to_der()?);
            bytes.extend(u16::try_from(key.len())?.to_be_bytes());
            bytes.extend_from_slice(&key);
            bytes.extend_from_slice(primary.proof.as_ref());
            bytes.extend_from_slice(primary.seed.as_ref());
        }
        let mut buffer = [0; MAX_BUFFER_SIZE];
        for (handle, object) in &self.persistent {
            let payload = object
                .payload(&mut buffer)
                .map_err(|rc| anyhow!("cannot save object: {rc}"))?;
            bytes.extend(handle.to_be_bytes());
            bytes.extend(object.hierarchy().value().to_be_bytes());
            bytes.extend(u16::try_from(payload.len())?.to_be_bytes());
            bytes.extend_from_slice(payload);
        }
        let digest = sha256(&bytes);
        bytes.extend(digest);
        ensure!(bytes.len() <= Self::MAX_STATE, "emulator state too large");
        Ok(bytes)
    }

    fn record<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
        let mut length = [0; 2];
        input.read_exact(&mut length)?;
        input
            .split_off(..usize::from(u16::from_be_bytes(length)))
            .context("truncated record")
    }

    pub(in crate::emulator) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= Self::MAX_STATE, "emulator state too large");
        let (body, digest) = bytes.split_last_chunk::<32>().context("truncated state")?;
        ensure!(sha256(body) == *digest, "state checksum mismatch");
        let mut store = Self::default();
        let legacy = body.starts_with(Self::LEGACY_HEADER);
        let (count, mut input) = if legacy {
            (Self::HIERARCHIES.len(), &body[Self::LEGACY_HEADER.len()..])
        } else {
            let records = if let Some(mut input) = body.strip_prefix(Self::HEADER) {
                let mut proof = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
                input.read_exact(proof.as_mut())?;
                store.verification_proof = Some(proof);
                input
            } else {
                body.strip_prefix(Self::TEMPLATE_HEADER)
                    .context("unsupported state format")?
            };
            let (count, input) = records.split_first().context("truncated state")?;
            (usize::from(*count), input)
        };
        for index in 0..count {
            let id = if legacy {
                PrimaryId::new(Self::HIERARCHIES[index], &storage_primary_template())
                    .map_err(|rc| anyhow!("invalid legacy template: {rc}"))?
            } else {
                let (hierarchy, rest) = TpmRh::unmarshal(input)?;
                ensure!(Self::HIERARCHIES.contains(&hierarchy), "unknown hierarchy");
                let (id, rest) = PrimaryId::read(hierarchy, rest)
                    .map_err(|rc| anyhow!("invalid primary: {rc}"))?;
                input = rest;
                id
            };
            ensure!(!store.primaries.contains_key(&id), "duplicate primary");
            let der = Self::record(&mut input)?;
            let key = PKey::private_key_from_der(der)?;
            match id.algorithm {
                KeyKind::EccP256 => {
                    let ec = key.ec_key()?;
                    ensure!(
                        ec.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
                        "unexpected primary curve"
                    );
                    ec.check_key()?;
                }
                KeyKind::Rsa2048 => {
                    let rsa = key.rsa()?;
                    ensure!(
                        rsa.n().num_bits() == 2048
                            && rsa.e().to_vec() == [1, 0, 1]
                            && rsa.check_key()?,
                        "invalid RSA primary"
                    );
                }
            }
            ensure!(
                Zeroizing::new(key.private_key_to_der()?).as_slice() == der,
                "invalid primary encoding"
            );
            let mut proof = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
            let mut seed = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
            input.read_exact(proof.as_mut())?;
            input.read_exact(seed.as_mut())?;
            let primary = Primary::new(id, key, proof, seed)
                .map_err(|rc| anyhow!("cannot restore primary: {rc}"))?;
            store.primaries.insert(id, Rc::new(primary));
        }
        while !input.is_empty() {
            ensure!(
                store.persistent.len() < Self::PERSISTENT_LIMIT as usize,
                "too many persistent objects"
            );
            let mut word = [0; 4];
            input.read_exact(&mut word)?;
            let handle = u32::from_be_bytes(word);
            let authority =
                Self::authority(handle).map_err(|rc| anyhow!("invalid persistent handle: {rc}"))?;
            let (hierarchy, rest) = TpmRh::unmarshal(input)?;
            input = rest;
            let payload = Self::record(&mut input)?;
            let (id, payload) = if legacy {
                let id = PrimaryId::new(hierarchy, &storage_primary_template())
                    .map_err(|rc| anyhow!("invalid legacy template: {rc}"))?;
                (id, payload)
            } else {
                PrimaryId::read(hierarchy, payload).map_err(|rc| anyhow!("invalid parent: {rc}"))?
            };
            let primary = store.primaries.get(&id).context("unknown parent")?;
            ensure!(
                (hierarchy == TpmRh::Platform) == (authority == TpmRh::Platform),
                "wrong hierarchy for persistent handle"
            );
            let object = Object::restore(primary, payload)
                .map_err(|rc| anyhow!("invalid object {handle:08x}: {rc}"))?;
            ensure!(
                store.persistent.insert(handle, object).is_none(),
                "duplicate handle {handle:08x}"
            );
        }
        Ok(store)
    }
}
