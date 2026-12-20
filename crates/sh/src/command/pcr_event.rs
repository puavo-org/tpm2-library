// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy

use crate::{
    cli::Task,
    command::common::HexInput,
    io::{parse_u32, read_file_input},
    task::TaskContext,
};
use anyhow::{Result, ensure};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    basic::TpmHandle,
    constant::{MAX_EVENT_SIZE, TPM_PCR_SELECT_MAX},
    data::{Tpm2bEvent, TpmuHa},
    frame::{TpmPcrEventCommand, TpmPcrEventResponse},
};

fn parse_pcr_index(input: &str) -> Result<TpmHandle, String> {
    parse_u32(input)
        .ok()
        .filter(|index| *index < u32::from(TPM_PCR_SELECT_MAX) * 8)
        .map(TpmHandle::new)
        .ok_or_else(|| "expected a PCR index".to_string())
}

/// Extend a PCR and print the event digests.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "pcr-event", help_triggers("-h", "--help", "help"))]
pub struct PcrEvent {
    /// PCR index
    #[argh(positional, arg_name = "index", from_str_fn(parse_pcr_index))]
    pub pcr_index: TpmHandle,

    /// event file (default: standard input)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// event data in hexadecimal instead of binary input
    #[argh(option)]
    data: Option<HexInput<MAX_EVENT_SIZE>>,
}

impl Task for PcrEvent {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.data.is_none() || self.input.is_none(),
            "--data and --input are mutually exclusive"
        );
        Ok(())
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        let bytes = match self.data.as_deref() {
            Some(data) => data,
            None => &read_file_input(self.input.as_deref(), MAX_EVENT_SIZE)?,
        };
        let event_data = Tpm2bEvent::try_from(bytes)?;
        let command = TpmPcrEventCommand {
            event_data,
            handles: [self.pcr_index],
        };

        let auth = task_state.auth_for(self.pcr_index);

        let resp = task_state.execute(device, &command, Some(&auth))?;
        let pcr_resp = resp.unmarshal::<TpmPcrEventResponse>()?;

        let clauses: Vec<String> = pcr_resp
            .digests
            .iter()
            .filter_map(|digest_struct| {
                if let TpmuHa::Digest(bytes) = &digest_struct.digest {
                    let hash = TpmHash::try_from(digest_struct.hash_alg).map_or_else(
                        |_| format!("{:?}", digest_struct.hash_alg),
                        |hash| hash.to_string(),
                    );
                    Some(format!(
                        "{}:{}:{}",
                        hash,
                        self.pcr_index.value(),
                        hex::encode(bytes)
                    ))
                } else {
                    None
                }
            })
            .collect();

        writeln!(writer, "{}", clauses.join("+"))?;

        Ok(())
    }
}
