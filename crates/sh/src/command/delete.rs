// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use crate::{
    cli::Task,
    error::device_err,
    handle::HandlePattern,
    task::{TaskContext, TaskState},
};
use anyhow::{Result, anyhow};
use argh::FromArgs;
use tpm2_device::TpmDevice;
use tpm2_protocol::{basic::TpmUint32, data::TpmHt};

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
        let tpm_result = delete_tpm_handles(task_state, device, writer, self.handle);
        let vtpm_result = delete_vtpm_handles(task_state, writer, self.handle);

        tpm_result.and(vtpm_result)
    }
}

/// Flushes matching sessions and transient objects and evicts persistent ones.
fn delete_tpm_handles(
    task_state: &mut TaskState,
    dev: &mut TpmDevice,
    writer: &mut dyn std::io::Write,
    pattern: HandlePattern,
) -> Result<()> {
    let mut failed = false;

    for class in [
        TpmHt::HmacSession,
        TpmHt::PolicySession,
        TpmHt::Transient,
        TpmHt::Persistent,
    ] {
        let handles = match dev.fetch_handles(class) {
            Ok(handles) => handles,
            Err(e) => {
                log::error!("listing {class} handles: {e}");
                failed = true;
                continue;
            }
        };

        for handle in handles {
            let handle = handle.into();
            if !pattern.matches(handle) {
                continue;
            }

            let result = match class {
                TpmHt::HmacSession | TpmHt::PolicySession | TpmHt::Transient => dev
                    .flush_context(TpmUint32::new(handle))
                    .map_err(device_err)
                    .map(|()| {
                        if class == TpmHt::Transient {
                            task_state.untrack(TpmUint32::new(handle));
                        }
                    }),
                TpmHt::Persistent => {
                    let persistent_handle = TpmUint32::new(handle);
                    task_state.evict_control(dev, persistent_handle, persistent_handle)
                }
                _ => Ok(()),
            };

            match result {
                Ok(()) => {
                    if let Err(e) = writeln!(writer, "{handle:08x}") {
                        return Err(e.into());
                    }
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

/// Removes matching entries from the context cache.
fn delete_vtpm_handles(
    task_state: &mut TaskState,
    writer: &mut dyn std::io::Write,
    pattern: HandlePattern,
) -> Result<()> {
    let Some(cache) = task_state.cache.as_mut() else {
        return Ok(());
    };

    let matched_handles: Vec<u32> = cache
        .key_iter()
        .map(|(h, _)| h.value())
        .filter(|&h| pattern.matches(h))
        .collect();

    if matched_handles.is_empty() {
        return Ok(());
    }

    let mut failed = false;

    for vhandle in matched_handles {
        match cache.remove(TpmUint32::new(vhandle)) {
            Ok(all_deleted_handles) => {
                for deleted_vhandle in all_deleted_handles {
                    if let Err(e) = writeln!(writer, "{deleted_vhandle:08x}") {
                        return Err(e.into());
                    }
                }
            }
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
