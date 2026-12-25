// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{KeyKind, Object, ObjectStore, Primary, PrimaryId, PrimaryRole, Service};
use crate::service::Profile;
use anyhow::{Context, Result, anyhow, ensure};
use openssl::{
    nid::Nid,
    pkey::{PKey, Private},
    sha::sha256,
};
use std::{io::Read, rc::Rc};
use tpm2_protocol::{
    TpmMarshal, TpmUnmarshal, TpmWriter,
    basic::TpmHandle,
    data::{TpmCc, TpmRh},
};
use zeroize::Zeroizing;

impl KeyKind {
    fn decode_key(self, der: &[u8]) -> Result<PKey<Private>> {
        let key = PKey::private_key_from_der(der)?;
        match self {
            Self::EccP256 => {
                let ec = key.ec_key()?;
                ensure!(
                    ec.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
                    "unexpected primary curve"
                );
                ec.check_key()?;
            }
            Self::Rsa2048 => {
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
        Ok(key)
    }
}

impl PrimaryId {
    fn has_certificate_record(self, profile: &Profile) -> bool {
        self.role == PrimaryRole::Endorsement && profile.commands.contains_key(&TpmCc::NvRead)
    }
}

impl ObjectStore {
    pub(in crate::service) const MAX_STATE: usize = 64 * 1024;
    const HEADER: &[u8] = b"TPM2SH\0\x05";
    const HIERARCHIES: [TpmRh; 3] = [TpmRh::Owner, TpmRh::Endorsement, TpmRh::Platform];

    pub(in crate::service) fn encode(&self, profile: &Profile) -> Result<Zeroizing<Vec<u8>>> {
        // Never reallocate a buffer containing private keys or hierarchy proofs.
        let mut bytes = Zeroizing::new(vec![0; Self::MAX_STATE]);
        let mut writer = TpmWriter::new(&mut bytes);
        writer.write_bytes(Self::HEADER)?;
        writer.write_bytes(&profile.fingerprint())?;
        let millis = self
            .clock
            .millis()
            .map_err(|rc| anyhow!("cannot read clock: {rc}"))?;
        writer.write_bytes(&millis.to_be_bytes())?;
        writer.write_bytes(&self.clock.reset_count.to_be_bytes())?;
        writer.write_bytes(&[u8::from(self.verification_proof.is_some())])?;
        if let Some(proof) = &self.verification_proof {
            writer.write_bytes(proof.as_ref())?;
        }
        let primaries = self
            .primaries
            .values()
            .filter(|p| p.id.hierarchy != TpmRh::Null);
        writer.write_bytes(&[u8::try_from(primaries.clone().count())?])?;
        for primary in primaries {
            primary.id.hierarchy.marshal(&mut writer)?;
            let template = primary
                .id
                .template()
                .map_err(|rc| anyhow!("invalid primary: {rc}"))?;
            template.marshal(&mut writer)?;
            let key = Zeroizing::new(primary.key.private_key_to_der()?);
            Self::write_record(&mut writer, &key)?;
            writer.write_bytes(primary.proof.as_ref())?;
            writer.write_bytes(primary.seed.as_ref())?;
            if primary.id.has_certificate_record(profile) {
                let index = primary.id.algorithm.certificate_index();
                let der = self
                    .certificates
                    .get(&index)
                    .map_or(&[][..], |cert| cert.der.as_slice());
                Self::write_record(&mut writer, der)?;
            }
        }
        let mut buffer = Zeroizing::new([0; Self::MAX_CONTEXT]);
        for (handle, object) in &self.persistent {
            let payload = object
                .payload(&mut buffer[..])
                .map_err(|rc| anyhow!("cannot save object: {rc}"))?;
            writer.write_bytes(&handle.to_be_bytes())?;
            object.hierarchy().marshal(&mut writer)?;
            Self::write_record(&mut writer, payload)?;
        }
        let digest = sha256(writer.as_bytes());
        writer.write_bytes(&digest)?;
        let len = writer.len();
        bytes.truncate(len);
        Ok(bytes)
    }

    fn write_record(writer: &mut TpmWriter, data: &[u8]) -> Result<()> {
        writer.write_bytes(&u16::try_from(data.len())?.to_be_bytes())?;
        writer.write_bytes(data)?;
        Ok(())
    }

    fn record<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
        let mut length = [0; 2];
        input.read_exact(&mut length)?;
        input
            .split_off(..usize::from(u16::from_be_bytes(length)))
            .context("truncated record")
    }

    pub(in crate::service) fn decode(bytes: &[u8], profile: &Profile) -> Result<Self> {
        ensure!(bytes.len() <= Self::MAX_STATE, "TPM state too large");
        let (body, digest) = bytes.split_last_chunk::<32>().context("truncated state")?;
        ensure!(sha256(body) == *digest, "state checksum mismatch");
        let mut store = Self::default();
        let records = body
            .strip_prefix(Self::HEADER)
            .context("unsupported state format")?
            .strip_prefix(&profile.fingerprint())
            .context("chip profile mismatch")?;
        let (millis, records) = records.split_first_chunk().context("missing clock")?;
        let (resets, records) = records.split_first_chunk().context("missing reset count")?;
        store.clock.offset = u64::from_be_bytes(*millis);
        store.clock.reset_count = u32::from_be_bytes(*resets);
        let (&flag, mut input) = records.split_first().context("truncated state")?;
        ensure!(flag <= 1, "invalid verification proof flag");
        if flag == 1 {
            let mut proof = Zeroizing::new([0; Service::DIGEST_SIZE]);
            input.read_exact(proof.as_mut())?;
            store.verification_proof = Some(proof);
        }
        let (&count, mut input) = input.split_first().context("truncated state")?;
        for _ in 0..count {
            let (hierarchy, rest) = TpmRh::unmarshal(input)?;
            ensure!(Self::HIERARCHIES.contains(&hierarchy), "unknown hierarchy");
            let (id, rest) =
                PrimaryId::read(hierarchy, rest).map_err(|rc| anyhow!("invalid primary: {rc}"))?;
            let template = id
                .template()
                .map_err(|rc| anyhow!("invalid primary: {rc}"))?;
            profile
                .check_public(&template)
                .map_err(|rc| anyhow!("primary outside profile: {rc}"))?;
            input = rest;
            ensure!(!store.primaries.contains_key(&id), "duplicate primary");
            let key = id.algorithm.decode_key(Self::record(&mut input)?)?;
            let mut proof = Zeroizing::new([0; Service::DIGEST_SIZE]);
            let mut seed = Zeroizing::new([0; Service::DIGEST_SIZE]);
            input.read_exact(proof.as_mut())?;
            input.read_exact(seed.as_mut())?;
            let primary = Primary::new(id, key, proof, seed)
                .map_err(|rc| anyhow!("cannot restore primary: {rc}"))?;
            if id.has_certificate_record(profile) {
                let der = Self::record(&mut input)?;
                if !der.is_empty() {
                    store.install_certificate(&primary, der.to_vec())?;
                }
            }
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
            let authority = crate::handle::persistent_hierarchy(TpmHandle::new(handle))
                .with_context(|| format!("invalid persistent handle: {handle:08x}"))?;
            let (hierarchy, rest) = TpmRh::unmarshal(input)?;
            input = rest;
            let payload = Self::record(&mut input)?;
            let (id, payload) = PrimaryId::read(hierarchy, payload)
                .map_err(|rc| anyhow!("invalid parent: {rc}"))?;
            let primary = store.primaries.get(&id).context("unknown parent")?;
            ensure!(
                (hierarchy == TpmRh::Platform) == (authority == TpmRh::Platform),
                "wrong hierarchy for persistent handle"
            );
            let object = Object::restore(primary, payload)
                .map_err(|rc| anyhow!("invalid object {handle:08x}: {rc}"))?;
            profile
                .check_public(&object.public().out_public)
                .map_err(|rc| anyhow!("object outside profile: {rc}"))?;
            ensure!(
                store.persistent.insert(handle, object).is_none(),
                "duplicate handle {handle:08x}"
            );
        }
        Ok(store)
    }
}
