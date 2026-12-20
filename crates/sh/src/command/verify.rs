// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod event_log;

use crate::{
    cli::Task,
    command::{
        credential::{AttestationKey, Enrollment},
        quote::Nonce,
    },
    io::read_binary,
    pcr::PcrValues,
    task::TaskContext,
};
use anyhow::Result;
use argh::FromArgs;
use std::{io::Write, path::PathBuf};

/// Verify a quote, nonce and PCR digest without a TPM.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "verify", help_triggers("-h", "--help", "help"))]
pub struct Verify {
    /// enrollment file from create --enrollment
    #[argh(positional)]
    enrollment: PathBuf,
    /// expected nonce in hexadecimal (16 to 64 bytes)
    #[argh(option)]
    nonce: Nonce,
    /// trusted PCR values from read --pcrs or quote --pcr-values
    #[argh(option)]
    baseline: PathBuf,
    /// binary TCG EFI event log for PCRs 0 through 15
    #[argh(option)]
    event_log: Option<PathBuf>,
    /// binary quote file (default: standard input)
    #[argh(option, short = 'I')]
    input: Option<PathBuf>,
}

impl Task for Verify {
    fn is_local(&self) -> bool {
        true
    }

    fn run(&self, _: &mut TaskContext, _: &mut dyn Write, _: bool) -> Result<()> {
        let key = Enrollment::read(&self.enrollment)?.attestation_key()?;
        let baseline = PcrValues::read(&self.baseline)?;
        let quote = read_binary(self.input.as_deref(), AttestationKey::QUOTE_LIMIT)?;
        key.verify_quote(&quote, &self.nonce, &baseline)?;
        if let Some(path) = &self.event_log {
            event_log::Replay::verify(path, &baseline)?;
        }
        Ok(())
    }
}
