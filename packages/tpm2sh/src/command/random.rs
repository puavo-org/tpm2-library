// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    cli::{Hierarchy, Task},
    error::device_err,
    io::write_secret,
    task::{Auth, TaskContext},
};
use anyhow::{Result, bail, ensure};
use argh::FromArgs;
use std::{io::Write, num::NonZeroU16, path::PathBuf};
use tpm2_protocol::data::TpmRh;
use zeroize::Zeroizing;

/// Generate random bytes.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "random", help_triggers("-h", "--help", "help"))]
pub struct Random {
    /// number of bytes (1 to 65535)
    #[argh(positional)]
    count: NonZeroU16,

    /// bind an encrypted HMAC session to a hierarchy
    #[argh(option, arg_name = "hierarchy")]
    bind: Option<Hierarchy>,

    /// binary file (default: hex on stdout)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

impl Task for Random {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.bind != Some(Hierarchy::Null),
            "cannot bind to the null hierarchy"
        );
        Ok(())
    }

    fn run(&self, context: &mut TaskContext, writer: &mut dyn Write, _: bool) -> Result<()> {
        let (device, state) = context.parts()?;
        let bind = if let Some(hierarchy) = self.bind {
            let rh = TpmRh::from(hierarchy);
            let Some(Auth::Hmac(auth)) = state.auth_map.get(&rh.value().into()) else {
                bail!(
                    "--bind {hierarchy} requires -A {hierarchy}:hmac=command or equivalent TPM2SH_AUTH"
                );
            };
            Some((rh, auth))
        } else {
            None
        };
        let mut bytes = Zeroizing::new(vec![0; usize::from(self.count.get())]);
        device.get_random(&mut bytes, bind).map_err(device_err)?;
        write_secret(writer, self.output.as_deref(), &bytes)
    }
}
