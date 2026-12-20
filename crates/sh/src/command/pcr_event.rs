// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy

use crate::{
    cli::Task,
    command::common::HexInput,
    io::{read_file_input, write_hex},
    pcr::PcrIndex,
    task::TaskContext,
};
use anyhow::{Result, ensure};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    constant::MAX_EVENT_SIZE,
    data::{Tpm2bEvent, TpmuHa},
    frame::{TpmPcrEventCommand, TpmPcrEventResponse},
};

/// Extend a PCR and print the event digests.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "pcr-event", help_triggers("-h", "--help", "help"))]
pub struct PcrEvent {
    /// PCR index
    #[argh(positional)]
    index: PcrIndex,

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
        let index = self.index.value();
        let handle = index.into();
        let command = TpmPcrEventCommand {
            event_data,
            handles: [handle],
        };

        let auth = task_state.auth_for(handle);

        let resp = task_state.execute(device, &command, Some(&auth))?;
        let pcr_resp = resp.unmarshal::<TpmPcrEventResponse>()?;

        let mut separator = "";
        for entry in pcr_resp.digests.iter() {
            let TpmuHa::Digest(bytes) = &entry.digest else {
                continue;
            };
            match TpmHash::try_from(entry.hash_alg) {
                Ok(hash) => write!(writer, "{separator}{hash}:{index}:"),
                Err(_) => write!(writer, "{separator}{:?}:{index}:", entry.hash_alg),
            }?;
            write_hex(writer, bytes.as_ref())?;
            separator = "+";
        }
        writeln!(writer)?;

        Ok(())
    }
}
