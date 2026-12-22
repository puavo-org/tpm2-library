// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use crate::{
    cli::Task,
    error::device_err,
    handle::HandlePattern,
    task::{TaskContext, TaskState},
};
use anyhow::{Result, anyhow, ensure};
use argh::FromArgs;
use std::collections::BTreeSet;
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_protocol::{
    basic::TpmHandle,
    data::{TpmHt, TpmRcBase},
};

/// Delete objects and sessions.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "delete", help_triggers("-h", "--help", "help"))]
pub struct Delete {
    /// handle or pattern (? for one digit, * for the rest)
    #[argh(positional)]
    handle: HandlePattern,
}

impl Task for Delete {
    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        let mut deleted = BTreeSet::new();
        let flushed = delete_tpm_handles(
            task_state,
            device,
            self.handle,
            &[
                TpmHt::LOADED_SESSION,
                TpmHt::SAVED_SESSION,
                TpmHt::Transient,
            ],
            &mut deleted,
        );
        let persistent = delete_tpm_handles(
            task_state,
            device,
            self.handle,
            &[TpmHt::Persistent],
            &mut deleted,
        );
        // A wildcard can also match descendants directly. Leave the cache
        // intact if any requested persistent eviction could not be verified.
        let cache =
            persistent.and_then(|()| delete_vtpm_handles(task_state, self.handle, &mut deleted));
        for handle in deleted {
            writeln!(writer, "{handle:08x}")?;
        }
        flushed.and(cache)
    }
}

/// Flushes matching sessions and transient objects and evicts persistent ones.
fn delete_tpm_handles(
    task_state: &mut TaskState,
    dev: &mut TpmDevice,
    pattern: HandlePattern,
    classes: &[TpmHt],
    deleted: &mut BTreeSet<TpmHandle>,
) -> Result<()> {
    let mut failed = false;

    for &class in classes {
        let handles = match dev.fetch_handles(class) {
            Ok(handles) => handles,
            Err(e) => {
                log::error!("listing {class} handles: {e}");
                failed = true;
                continue;
            }
        };

        for handle in handles {
            if !pattern.matches(handle.value()) {
                continue;
            }

            let result = if class == TpmHt::Persistent {
                evict_persistent(task_state, dev, handle)
            } else {
                dev.flush_context(handle).map_err(device_err)
            };

            match result {
                Ok(()) => {
                    if class == TpmHt::Transient {
                        task_state.untrack(handle);
                    }
                    deleted.insert(handle);
                }
                Err(e) => {
                    log::error!("{handle:08x}: {e}");
                    failed = true;
                }
            }
        }
    }

    if failed {
        Err(anyhow!("delete failed"))
    } else {
        Ok(())
    }
}

fn evict_persistent(
    task_state: &mut TaskState,
    dev: &mut TpmDevice,
    handle: TpmHandle,
) -> Result<()> {
    task_state.evict_control(dev, handle, handle)?;
    match dev.read_public(handle) {
        Err(TpmDeviceError::TpmRc(rc))
            if matches!(rc.base(), TpmRcBase::Handle | TpmRcBase::ReferenceH0) =>
        {
            Ok(())
        }
        Err(e) => Err(device_err(e)),
        Ok(_) => Err(anyhow!("handle still present after eviction")),
    }
}

/// Removes matching entries from the context cache.
fn delete_vtpm_handles(
    task_state: &mut TaskState,
    pattern: HandlePattern,
    deleted: &mut BTreeSet<TpmHandle>,
) -> Result<()> {
    let Some(cache) = task_state.cache.as_mut() else {
        return Ok(());
    };

    let matched_handles: Vec<_> = cache
        .key_iter()
        .filter_map(|(handle, _)| pattern.matches(handle.value()).then_some(handle))
        .collect();
    for &handle in &matched_handles {
        ensure!(
            TpmHt::from_handle(handle.value()) != Some(TpmHt::Persistent)
                || deleted.contains(&handle),
            "eviction not verified: {handle:08x}"
        );
    }

    let mut failed = false;

    for vhandle in matched_handles {
        match cache.remove(vhandle) {
            Ok(handles) => deleted.extend(handles),
            Err(e) => {
                log::error!("{vhandle:08x}: {e}");
                failed = true;
            }
        }
    }

    if failed {
        Err(anyhow!("delete failed"))
    } else {
        Ok(())
    }
}
