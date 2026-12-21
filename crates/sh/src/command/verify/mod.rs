// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod event_log;

use crate::{
    cli::Task,
    command::{credential::AttestationKey, quote::Nonce},
    io::read_binary,
    pcr::PcrValues,
    task::TaskContext,
};
use anyhow::Result;
use argh::FromArgs;
use std::{io::Write, path::PathBuf};

/// Verify a PCR quote.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "verify",
    usage = "[options] --nonce <hex> --baseline <file> <enrolled-key>",
    help_triggers("-h", "--help", "help")
)]
pub struct Verify {
    /// trusted key file from enroll
    #[argh(positional, arg_name = "enrolled-key")]
    enrolled_key: PathBuf,
    /// expected nonce (16 to 64 bytes)
    #[argh(option, arg_name = "hex")]
    nonce: Nonce,
    /// trusted PCR values
    #[argh(option, arg_name = "file")]
    baseline: PathBuf,
    /// binary TCG EFI event log (PCRs 0 to 15)
    #[argh(option, arg_name = "file")]
    event_log: Option<PathBuf>,
    /// quote file (default: stdin)
    #[argh(option, short = 'I')]
    input: Option<PathBuf>,
}

impl Task for Verify {
    fn is_local(&self) -> bool {
        true
    }

    fn run(&self, _: &mut TaskContext, _: &mut dyn Write, _: bool) -> Result<()> {
        let key = AttestationKey::read_enrolled(&self.enrolled_key)?;
        let baseline = PcrValues::read(&self.baseline)?;
        let quote = read_binary(self.input.as_deref(), AttestationKey::QUOTE_LIMIT)?;
        key.verify_quote(&quote, &self.nonce, &baseline)?;
        if let Some(path) = &self.event_log {
            event_log::Replay::verify(path, &baseline)?;
        }
        Ok(())
    }
}
