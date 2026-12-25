// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Abstractions and logic for handling Platform Configuration Registers (PCRs).

use crate::{
    error::device_err,
    io::{parse_u32, read_public_file},
};

use anyhow::{Context, Result, anyhow, ensure};
use std::{collections::HashMap, io::Write, path::Path, str::FromStr};
use tpm2_crypto::TpmHash;
use tpm2_policy_language::TpmPolicyContext;

use tpm2_device::TpmDevice;
use tpm2_protocol::{
    constant::{MAX_DIGEST_SIZE, TPM_PCR_SELECT_MAX},
    data::{Tpm2bDigest, TpmAlgId, TpmlPcrSelection, TpmsPcrSelection},
    frame::{TpmPcrReadCommand, TpmPcrReadResponse},
};

type Banks = HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>;

/// Number of PCRs in each bank of a PC Client platform TPM.
pub(crate) const PCR_COUNT: u8 = 24;

#[derive(Debug, Clone, Copy)]
pub(crate) struct PcrIndex(u32);

impl FromStr for PcrIndex {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let index = parse_u32(input).context("invalid PCR index")?;
        let limit = u32::from(TPM_PCR_SELECT_MAX) * 8;
        ensure!(index < limit, "expected a PCR index below {limit}");
        Ok(Self(index))
    }
}

impl PcrIndex {
    pub(crate) fn value(self) -> u32 {
        self.0
    }
}

/// Returns the hash of a PCR bank supported for attestation.
fn attestation_bank(alg: TpmAlgId) -> Result<TpmHash> {
    ensure!(
        matches!(alg, TpmAlgId::Sha256 | TpmAlgId::Sha384 | TpmAlgId::Sha512),
        "expected a SHA-256, SHA-384 or SHA-512 PCR bank"
    );
    Ok(alg.try_into()?)
}

#[derive(Debug)]
pub(crate) struct PcrSelection(pub TpmlPcrSelection);

impl FromStr for PcrSelection {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let selection =
            TpmPolicyContext::offline(usize::from(PCR_COUNT)).parse_pcr_selection(value)?;
        for (i, (bank, input)) in selection.iter().zip(value.split('+')).enumerate() {
            attestation_bank(bank.hash)?;
            ensure!(
                !selection.iter().take(i).any(|s| s.hash == bank.hash),
                "duplicate PCR bank"
            );
            ensure!(
                bank.pcr_select.indices().count() == input.split(',').count(),
                "duplicate PCR index"
            );
        }
        Ok(Self(selection))
    }
}

/// The value of one PCR.
pub(crate) struct PcrValue {
    pub hash: TpmHash,
    pub index: u32,
    pub digest: Tpm2bDigest,
}

impl FromStr for PcrValue {
    type Err = anyhow::Error;

    fn from_str(line: &str) -> Result<Self> {
        let (pcr, digest) = line.split_once(' ').context("expected bank:index digest")?;
        let (bank, index) = pcr.split_once(':').context("expected bank:index digest")?;
        let hash = bank
            .parse::<TpmHash>()
            .ok()
            .and_then(|hash| attestation_bank(hash.into()).ok())
            .with_context(|| format!("invalid PCR bank {bank}"))?;
        let index = index
            .parse::<u32>()
            .ok()
            .filter(|index| *index < u32::from(PCR_COUNT))
            .with_context(|| format!("invalid PCR index {index}"))?;
        let mut bytes = [0; MAX_DIGEST_SIZE];
        let bytes = &mut bytes[..hash.size()];
        hex::decode_to_slice(digest, bytes)
            .with_context(|| format!("expected a {}-byte hexadecimal digest", hash.size()))?;
        Ok(Self {
            hash,
            index,
            digest: Tpm2bDigest::try_from(&*bytes)?,
        })
    }
}

/// PCR values in a text file with one `bank:index digest` line per PCR.
pub(crate) struct PcrValues(Vec<PcrValue>);

impl PcrValues {
    pub fn read(path: &Path) -> Result<Self> {
        let text = String::from_utf8(read_public_file(path, 64 * 1024)?)
            .context("expected PCR values in text")?;
        let mut values: Vec<PcrValue> = Vec::new();
        for (number, line) in text.lines().enumerate() {
            let value = line
                .parse::<PcrValue>()
                .with_context(|| format!("{}: line {}", path.display(), number + 1))?;
            ensure!(
                !values
                    .iter()
                    .any(|other| other.hash == value.hash && other.index == value.index),
                "duplicate PCR {}:{}",
                value.hash,
                value.index
            );
            values.push(value);
        }
        ensure!(!values.is_empty(), "{}: no PCR values", path.display());
        Ok(Self(values))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        const MAX_LINE_OVERHEAD: usize = "sha256:23 \n".len();
        let capacity = self
            .iter()
            .map(|value| MAX_LINE_OVERHEAD + 2 * value.digest.as_ref().len())
            .sum();
        let mut text = Vec::with_capacity(capacity);
        for value in &self.0 {
            write!(text, "{}:{} ", value.hash, value.index)?;
            let digest = value.digest.as_ref();
            let start = text.len();
            text.resize(start + 2 * digest.len(), 0);
            hex::encode_to_slice(digest, &mut text[start..])?;
            text.push(b'\n');
        }
        Ok(text)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &PcrValue> {
        self.0.iter()
    }

    /// Returns the digest of the values in the order of `selection`, which
    /// must select exactly these PCRs.
    pub fn digest(&self, hash: TpmHash, selection: &TpmlPcrSelection) -> Result<Tpm2bDigest> {
        let mut remaining: HashMap<_, _> = self
            .0
            .iter()
            .map(|value| ((value.hash, value.index), Some(&value.digest)))
            .collect();
        let mut hasher = hash.hasher()?;
        for bank in selection.iter() {
            let bank_hash = attestation_bank(bank.hash)?;
            for index in bank.pcr_select.indices() {
                let digest = remaining
                    .get_mut(&(bank_hash, index))
                    .with_context(|| format!("PCR {bank_hash}:{index} is not in the baseline"))?
                    .take()
                    .with_context(|| {
                        format!("duplicate PCR {bank_hash}:{index} in the selection")
                    })?;
                hasher.update(digest)?;
            }
        }
        ensure!(
            remaining.values().all(Option::is_none),
            "the quote omits baseline PCRs"
        );
        Ok(hasher.finish()?)
    }
}

/// Reads all PCRs from the active banks.
///
/// # Errors
/// Returns an error if a TPM command fails or a PCR response is incomplete.
pub fn read_all_pcrs(device: &mut TpmDevice) -> Result<Banks> {
    let (algs, common_mask) = device.fetch_pcr_bank_list().map_err(device_err)?;
    let mut remaining_selection = TpmlPcrSelection::new();
    for hash in algs {
        remaining_selection.try_push(TpmsPcrSelection {
            hash,
            pcr_select: common_mask,
        })?;
    }
    PcrSelection(remaining_selection).read(device)
}

impl PcrSelection {
    pub fn values(&self, device: &mut TpmDevice) -> Result<PcrValues> {
        let mut banks = self.read(device)?;
        let mut values = Vec::with_capacity(banks.values().map(HashMap::len).sum());
        for bank in self.0.iter() {
            let hash = attestation_bank(bank.hash)?;
            let digests = banks
                .get_mut(&bank.hash)
                .with_context(|| format!("{hash} bank missing"))?;
            for index in bank.pcr_select.indices() {
                let digest = digests
                    .remove(&index)
                    .with_context(|| format!("PCR {index} missing"))?;
                ensure!(
                    digest.as_ref().len() == hash.size(),
                    "invalid PCR {index} length"
                );
                values.push(PcrValue {
                    hash,
                    index,
                    digest,
                });
            }
        }
        Ok(PcrValues(values))
    }

    fn read(&self, device: &mut TpmDevice) -> Result<Banks> {
        let mut remaining_selection = self.0;
        let mut counter = None;
        let mut results = Banks::with_capacity(self.0.len());
        for bank in self.0.iter() {
            results.insert(
                bank.hash,
                HashMap::with_capacity(bank.pcr_select.indices().count()),
            );
        }
        while !is_selection_empty(&remaining_selection) {
            let cmd = TpmPcrReadCommand {
                pcr_selection_in: remaining_selection,
                handles: [],
            };

            let resp = device.transmit(&cmd, &[]).map_err(device_err)?;
            let pcr_resp = resp.unmarshal::<TpmPcrReadResponse>()?;
            ensure!(
                *counter.get_or_insert(pcr_resp.pcr_update_counter) == pcr_resp.pcr_update_counter,
                "PCRs changed during read"
            );

            let mut value_iter = pcr_resp.pcr_values.iter();
            for selection_out in pcr_resp.pcr_selection_out.iter() {
                let bank_store = results
                    .get_mut(&selection_out.hash)
                    .ok_or_else(|| anyhow!("invalid algorithm: {:?}", selection_out.hash))?;

                for index in selection_out.pcr_select.indices() {
                    let digest = value_iter
                        .next()
                        .ok_or_else(|| anyhow!("PCR digest missing"))?;
                    ensure!(
                        bank_store.insert(index, *digest).is_none(),
                        "duplicate PCR digest"
                    );
                }
            }
            ensure!(value_iter.next().is_none(), "unexpected PCR digest");

            let next = remaining_after_read(&remaining_selection, &pcr_resp.pcr_selection_out)?;
            ensure!(next != remaining_selection, "PCR read made no progress");
            remaining_selection = next;
        }

        Ok(results)
    }
}

fn is_selection_empty(selection: &TpmlPcrSelection) -> bool {
    selection
        .iter()
        .all(|s| s.pcr_select.iter().all(|&b| b == 0))
}

fn remaining_after_read(
    remaining: &TpmlPcrSelection,
    read: &TpmlPcrSelection,
) -> Result<TpmlPcrSelection> {
    let mut next = TpmlPcrSelection::new();
    for mut target in remaining.iter().copied() {
        for bank in read.iter().filter(|bank| bank.hash == target.hash) {
            let mut unexpected = bank.pcr_select;
            unexpected.subtract(&target.pcr_select);
            ensure!(unexpected.iter().all(|&b| b == 0), "unexpected PCR index");
            target.pcr_select.subtract(&bank.pcr_select);
        }
        next.try_push(target)?;
    }
    Ok(next)
}
