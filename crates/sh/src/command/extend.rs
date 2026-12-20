// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    cli::Task,
    command::common::{HexInput, check_digest_size},
    error::device_err,
    handle::NvIndex,
    io::{parse_u32, read_binary},
    task::TaskContext,
};
use anyhow::{Context, Result, ensure};
use argh::FromArgs;
use std::{io::Write, path::PathBuf, str::FromStr};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    constant::{MAX_NV_BUFFER_SIZE, TPM_PCR_SELECT_MAX},
    data::{Tpm2bMaxNvBuffer, TpmRh, TpmaNv, TpmlDigestValues, TpmtHa, TpmuHa},
    frame::{TpmNvExtendCommand, TpmNvExtendResponse, TpmPcrExtendCommand, TpmPcrExtendResponse},
};

#[derive(Debug)]
enum Target {
    Pcr { bank: TpmHash, index: u32 },
    Nv(NvIndex),
}

impl FromStr for Target {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if let Some((bank, index)) = s.split_once(':') {
            let bank = bank.parse().context("invalid PCR bank")?;
            let index = parse_u32(index).context("invalid PCR index")?;
            ensure!(
                index < u32::from(TPM_PCR_SELECT_MAX) * 8,
                "PCR index out of range"
            );
            Ok(Self::Pcr { bank, index })
        } else {
            s.parse().map(Self::Nv)
        }
    }
}

/// Extend a PCR with a digest or an NV index with data.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "extend", help_triggers("-h", "--help", "help"))]
pub struct Extend {
    /// bank:index (e.g., sha256:11) or NV index
    #[argh(positional)]
    target: Target,

    /// binary digest or data file (default: standard input)
    #[argh(option, short = 'I')]
    input: Option<PathBuf>,

    /// digest or data in hexadecimal instead of binary input
    #[argh(option)]
    data: Option<HexInput<MAX_NV_BUFFER_SIZE>>,
}

impl Task for Extend {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.data.is_none() || self.input.is_none(),
            "--data and --input are mutually exclusive"
        );
        let Some(data) = self.data.as_deref() else {
            return Ok(());
        };
        ensure!(!data.is_empty(), "empty --data");
        if let Target::Pcr { bank, .. } = self.target {
            check_digest_size(data, bank)?;
        }
        Ok(())
    }

    fn run(&self, context: &mut TaskContext, _: &mut dyn Write, _: bool) -> Result<()> {
        let limit = match self.target {
            Target::Pcr { bank, .. } => bank.size(),
            Target::Nv(_) => MAX_NV_BUFFER_SIZE,
        };
        let bytes = match self.data.as_deref() {
            Some(data) => data,
            None => &read_binary(self.input.as_deref(), limit)?,
        };
        let (device, state) = context.parts()?;
        match self.target {
            Target::Pcr { bank, index } => {
                let hash_alg = bank.into();
                let digest = TpmuHa::Digest(bytes.try_into()?);
                ensure!(
                    digest.matches_tag(hash_alg),
                    "expected a {}-byte {bank} digest",
                    bank.size()
                );
                let (banks, mask) = device.fetch_pcr_bank_list().map_err(device_err)?;
                ensure!(
                    banks.contains(&hash_alg)
                        && mask
                            .get(index as usize / 8)
                            .is_some_and(|b| b & (1 << (index % 8)) != 0),
                    "PCR {bank}:{index} is not allocated"
                );
                let mut digests = TpmlDigestValues::new();
                digests.try_push(TpmtHa { hash_alg, digest })?;
                let handle = index.into();
                let command = TpmPcrExtendCommand {
                    handles: [handle],
                    digests,
                };
                let auth = state.auth_for(handle);
                state
                    .execute(device, &command, Some(&auth))?
                    .unmarshal::<TpmPcrExtendResponse>()?;
            }
            Target::Nv(index) => {
                const NV_TYPE_MASK: u32 = 0xf0;
                let index = index.into();
                let attributes = state.read_nv_public(device, index)?.attributes;
                ensure!(
                    attributes.bits() & NV_TYPE_MASK == TpmaNv::EXTEND.bits(),
                    "NV index {index:08x} is not an extend index"
                );
                ensure!(
                    !state.auth_map.contains_key(&index) || attributes.contains(TpmaNv::AUTHWRITE),
                    "NV index {index:08x} does not permit index authorization for writes"
                );
                let handle = [
                    (TpmaNv::AUTHWRITE, index),
                    (TpmaNv::OWNERWRITE, (TpmRh::Owner as u32).into()),
                    (TpmaNv::PPWRITE, (TpmRh::Platform as u32).into()),
                ]
                .into_iter()
                .filter(|(flag, _)| attributes.contains(*flag))
                .map(|(_, handle)| handle)
                .min_by_key(|handle| !state.auth_map.contains_key(handle))
                .context("NV index requires policy authorization")?;
                let command = TpmNvExtendCommand {
                    handles: [handle, index],
                    data: Tpm2bMaxNvBuffer::try_from(bytes)?,
                };
                let auth = state.auth_for(handle);
                state
                    .execute(device, &command, Some(&auth))?
                    .unmarshal::<TpmNvExtendResponse>()?;
            }
        }
        Ok(())
    }
}
