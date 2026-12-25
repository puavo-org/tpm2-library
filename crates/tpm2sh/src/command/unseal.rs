// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy

use crate::{cli::Task, io::write_secret, task::TaskContext};
use anyhow::Result;
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_protocol::{
    basic::Tpm2b, constant::MAX_SENSITIVE_DATA, data::TpmCc, frame::TpmUnsealCommand,
};

/// Unseal data.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "unseal", help_triggers("-h", "--help", "help"))]
pub struct Unseal {
    /// sealed object handle (8 hex digits)
    #[argh(positional)]
    handle: crate::handle::ObjectHandle,

    /// binary file (default: hex on stdout)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,
}

impl Task for Unseal {
    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        let (item_handle, _, auth) =
            task_state.resolve_auth(device, self.handle.into(), TpmCc::Unseal)?;

        let unseal_cmd = TpmUnsealCommand {
            handles: [item_handle],
        };

        let resp = task_state.execute(device, &unseal_cmd, Some(&auth))?;
        resp.validate(TpmCc::Unseal)?;
        let (parameters, _) = resp.parameters_and_auth(TpmCc::Unseal)?;
        let data = Tpm2b::<MAX_SENSITIVE_DATA>::cast(parameters)?;
        write_secret(writer, self.output.as_deref(), data.data())
    }
}
