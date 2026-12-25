// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use crate::{cli::Task, io::parse_u32, task::TaskContext};
use anyhow::Result;
use argh::FromArgs;
use tpm2_protocol::data::TpmRc;

fn parse_rc(rc_str: &str) -> Result<TpmRc, String> {
    let value = parse_u32(rc_str).map_err(|_| "expected decimal or 0x-prefixed hex")?;
    TpmRc::try_from(value).map_err(|_| "unknown TPM return code".to_owned())
}

/// Decode a TPM return code.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "return-code",
    help_triggers("-h", "--help", "help")
)]
pub struct ReturnCode {
    /// decimal or 0x-prefixed hex
    #[argh(positional, from_str_fn(parse_rc))]
    pub rc: TpmRc,
}

impl Task for ReturnCode {
    fn run(
        &self,
        _context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        writeln!(writer, "{}", self.rc)?;
        Ok(())
    }

    fn is_local(&self) -> bool {
        true
    }
}
