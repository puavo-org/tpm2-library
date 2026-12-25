// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::Task,
    handle::{PersistentHandle, TransientHandle},
    task::TaskContext,
};
use anyhow::Result;
use argh::FromArgs;

/// Make a transient object persistent.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "evict", help_triggers("-h", "--help", "help"))]
pub struct Evict {
    /// source handle (8 hex digits)
    #[argh(positional)]
    transient: TransientHandle,

    /// destination handle (8 hex digits)
    #[argh(positional)]
    persistent: PersistentHandle,
}

impl Task for Evict {
    fn run(
        &self,
        context: &mut TaskContext,
        _writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (dev, task_state) = context.parts()?;
        let transient = self.transient.into();
        let persistent = self.persistent.into();
        let loaded = task_state.load_key_by_handle(dev, transient)?;

        task_state.evict_control(dev, loaded, persistent)?;

        if let Some(cache) = &mut task_state.cache {
            cache.promote_transient(transient, persistent)?;
        }
        Ok(())
    }
}
