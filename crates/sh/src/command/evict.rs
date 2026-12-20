// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::Task,
    handle::{PersistentHandle, TransientHandle},
    task::TaskContext,
};
use anyhow::{Result, anyhow};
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

        let cached = task_state
            .cache
            .as_ref()
            .map(|cache| {
                cache
                    .find_by_handle(transient)
                    .map(|key| {
                        (
                            key.public().clone(),
                            key.parent().clone(),
                            key.policy().to_vec(),
                        )
                    })
                    .ok_or_else(|| anyhow!("unknown handle: {}", self.transient))
            })
            .transpose()?;

        task_state.evict_control(dev, loaded, persistent)?;

        if let Some(cache) = task_state.cache.as_mut()
            && let Some((public, parent, policy)) = cached
        {
            cache.save_persistent(persistent, public, parent, policy)?;
            cache.flush()?;
            cache.remove(transient)?;
        }
        Ok(())
    }
}
