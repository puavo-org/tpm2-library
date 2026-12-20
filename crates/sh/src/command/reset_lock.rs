// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use crate::{cli::Task, task::TaskContext};
use anyhow::Result;
use argh::FromArgs;
use tpm2_protocol::{
    data::TpmRh,
    frame::{TpmDictionaryAttackLockResetCommand, TpmDictionaryAttackLockResetResponse},
};

/// Reset the lockout counter.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "reset-lock", help_triggers("-h", "--help", "help"))]
pub struct ResetLock {}

impl Task for ResetLock {
    fn run(
        &self,
        context: &mut TaskContext,
        _writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        let lock_handle = (TpmRh::Lockout as u32).into();
        let command = TpmDictionaryAttackLockResetCommand {
            handles: [lock_handle],
        };

        let auth = task_state.auth_for(lock_handle);

        let resp = task_state.execute(device, &command, Some(&auth))?;
        resp.unmarshal::<TpmDictionaryAttackLockResetResponse>()?;
        Ok(())
    }
}
