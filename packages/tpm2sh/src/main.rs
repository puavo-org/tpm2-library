// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

//! Manage TPM 2.0 objects, policies, and measurements on Linux, macOS and Windows.
//!
//! `serve` runs a persistent software TPM. On Linux, the optional `selftest`
//! feature exercises it in process without opening a socket or device.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

pub mod cli;
pub mod command;
pub mod error;
pub mod handle;
mod host;
pub mod io;
pub mod pcr;
#[cfg(all(target_os = "linux", feature = "selftest"))]
mod selftest;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod serve;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod service;
pub mod task;

#[cfg(windows)]
use crate::error::device_err;
use crate::{
    cli::{Task, TopLevel, UsageError},
    command::common::build_auth_map,
    task::{TaskContext, TaskStateProgress},
};

use anyhow::{Context, Result, ensure};

use std::{collections::HashMap, io::IsTerminal, path::Path, process, time::Duration};

use indicatif::ProgressBar;
pub use tpm2_cli::TEARDOWN;
use tpm2_cli::{env_path, log_builder, parse_cli};
use tpm2_device::TpmDevice;

struct CliProgress(ProgressBar);

impl TaskStateProgress for CliProgress {
    fn start(&self) {
        self.0.set_message("Waiting for TPM...");
        self.0.enable_steady_tick(Duration::from_millis(100));
    }

    fn stop(&self) {
        self.0.finish_and_clear();
    }
}

/// Runs one command and exits with status 130 on interruption. A server
/// stopped by a signal exits with status 0.
fn main() -> process::ExitCode {
    let cli: TopLevel = parse_cli();
    if cli.version {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return process::ExitCode::SUCCESS;
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let serve = matches!(cli.command, Some(cli::Command::Serve(_)));
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let serve = false;
    let result = execute_cli(cli);
    if TEARDOWN.requested() && !serve {
        return 130.into();
    }
    if let Err(err) = result {
        return tpm2_cli::report_error(&err);
    }
    process::ExitCode::SUCCESS
}

fn execute_cli(cli: TopLevel) -> Result<()> {
    tpm2_cli::check_backend()?;
    let command = cli
        .command
        .as_ref()
        .context(UsageError("missing command"))?;

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let cli::Command::Serve(serve) = command {
        ensure!(
            !cli.device.specified() && cli.vtpm.is_none() && cli.auth.is_empty(),
            UsageError("serve accepts no TPM device, --vtpm or --auth-cmd")
        );
        return serve.run();
    }

    log_builder()
        .try_init()
        .context("cannot install the logger")?;
    TEARDOWN.install()?;

    #[cfg(all(target_os = "linux", feature = "selftest"))]
    if let cli::Command::Selftest(selftest) = command {
        ensure!(
            !cli.device.specified() && cli.vtpm.is_none() && cli.auth.is_empty(),
            UsageError("selftest accepts no TPM device, --vtpm or --auth-cmd")
        );
        return selftest.run();
    }

    let task = command.validated_task(&cli.auth)?;
    let mut stdout = std::io::stdout();
    let is_tty = stdout.is_terminal();
    ensure!(
        !is_tty || !task.requires_redirected_stdout(),
        "refusing to write binary data to a terminal; use -O or redirect stdout"
    );
    ensure!(
        cli.auth.is_empty() || !task.is_local(),
        UsageError("this command does not accept --auth-cmd")
    );
    if task.is_local() {
        return run_task(task, None, None, HashMap::new(), &mut stdout, is_tty);
    }
    let prepared_import;
    let prepared_pin;
    let (task, entries): (&dyn Task, _) = match command {
        cli::Command::Import(import) => {
            prepared_import = import.prepare()?;
            (&prepared_import, cli.auth)
        }
        cli::Command::Pin(pin) => {
            prepared_pin = pin.prepare(&cli.auth)?;
            (&prepared_pin, Vec::new())
        }
        _ => (task, cli.auth),
    };
    let auth = build_auth_map(entries)?;
    let vtpm_dir = cli.vtpm.or_else(|| env_path("TPM2SH_VTPM"));
    if matches!(command, cli::Command::Pin(_)) {
        ensure!(
            auth.is_empty(),
            UsageError("pin does not accept TPM2SH_AUTH")
        );
        ensure!(
            vtpm_dir.is_none(),
            UsageError("pin accepts neither --vtpm nor TPM2SH_VTPM")
        );
        #[cfg(windows)]
        ensure!(
            !cli.device.specified(),
            UsageError("pin does not accept --pipe")
        );
    }
    #[cfg(unix)]
    let mut device = cli.device.open("TPM2SH_DEVICE").map_err(|err| match err {
        tpm2_cli::DeviceError::Missing => {
            UsageError("specify a TPM device with --device or TPM2SH_DEVICE").into()
        }
        err @ tpm2_cli::DeviceError::Open { .. } => anyhow::Error::new(err),
    })?;
    #[cfg(windows)]
    let mut device = cli.device.open().map_err(|err| match err {
        tpm2_cli::DeviceError::Tbs(source) => device_err(source),
        tpm2_cli::DeviceError::Pipe(err) => err,
    })?;
    run_task(
        task,
        Some(&mut device),
        vtpm_dir.as_deref(),
        auth,
        &mut stdout,
        is_tty,
    )
}

fn run_task(
    command: &dyn Task,
    device: Option<&mut TpmDevice>,
    vtpm_dir: Option<&Path>,
    auth_map: HashMap<tpm2_protocol::basic::TpmHandle, task::Auth>,
    writer: &mut dyn std::io::Write,
    is_tty: bool,
) -> Result<()> {
    let progress: Option<Box<dyn TaskStateProgress>> = if is_tty && device.is_some() {
        Some(Box::new(CliProgress(ProgressBar::new_spinner())))
    } else {
        None
    };

    let mut job = TaskContext::new(device, vtpm_dir, progress, auth_map)?;
    command.run(&mut job, writer, is_tty)
}
