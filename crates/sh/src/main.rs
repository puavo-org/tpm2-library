// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

//! Manage TPM 2.0 objects, policies, and measurements on Linux, macOS and Windows.
//!
//! Device commands use a Unix character device, Windows TPM Base Services, or
//! a local Windows named pipe. A context directory lets later invocations reuse
//! a virtual handle.
//!
//! `serve` exposes a persistent software TPM to QEMU on Linux and macOS or to
//! local named pipe clients on Windows. Linux also supports the kernel vTPM
//! proxy and can detach as a daemon. The optional Linux `selftest` command
//! runs the same software TPM in process without opening a socket or device.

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

use crate::{
    cli::{Task, TopLevel, UsageError},
    command::common::build_auth_map,
    error::device_err,
    task::{TaskContext, TaskStateProgress},
};

use anyhow::{Context, Result, ensure};

use std::{
    collections::HashMap,
    io::IsTerminal,
    path::{Path, PathBuf},
    process,
    sync::atomic::Ordering,
    time::Duration,
};

use indicatif::ProgressBar;
pub use tpm2_cli::TEARDOWN;
use tpm2_cli::{handle_signals, log_builder, parse_cli};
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
    if TEARDOWN.load(Ordering::Relaxed) && !serve {
        return 130.into();
    }
    if let Err(err) = result {
        eprintln!("{err:#}");
        return if err.is::<UsageError>() {
            2.into()
        } else {
            process::ExitCode::FAILURE
        };
    }
    process::ExitCode::SUCCESS
}

fn execute_cli(cli: TopLevel) -> Result<()> {
    tpm2_cli::check_backend()?;
    let command = cli
        .command
        .as_ref()
        .context(UsageError("missing command; try 'tpm2sh --help'"))?;

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let cli::Command::Serve(serve) = command {
        ensure!(
            cli.vtpm.is_none() && cli.auth.is_empty(),
            UsageError("serve takes neither --vtpm nor --auth")
        );
        #[cfg(windows)]
        ensure!(
            cli.pipe.is_none(),
            UsageError("specify the listen pipe after serve")
        );
        return serve.run();
    }

    log_builder()
        .try_init()
        .context("cannot install the logger")?;
    handle_signals()?;

    #[cfg(all(target_os = "linux", feature = "selftest"))]
    if let cli::Command::Selftest(selftest) = command {
        ensure!(
            cli.vtpm.is_none() && cli.auth.is_empty(),
            UsageError("selftest takes neither --vtpm nor --auth")
        );
        return selftest.run();
    }

    command.dispatch(|command| {
        let mut stdout = std::io::stdout();
        let is_tty = stdout.is_terminal();
        ensure!(
            !is_tty || !command.requires_redirected_stdout(),
            "refusing to write binary data to a terminal; use -O or redirect stdout"
        );
        if command.is_local() {
            return run_task(command, None, None, HashMap::new(), &mut stdout, is_tty);
        }
        let auth = build_auth_map(cli.auth)?;
        let vtpm_dir = cli.vtpm.or_else(|| {
            std::env::var_os("TPM2SH_VTPM")
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
        });
        #[cfg(unix)]
        let device_path = cli.device.or_else(|| {
            std::env::var_os("TPM2SH_DEVICE")
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
        });
        #[cfg(target_os = "linux")]
        let device_path = device_path.as_deref().unwrap_or(Path::new("/dev/tpmrm0"));
        #[cfg(all(unix, not(target_os = "linux")))]
        let device_path = device_path.as_deref().context(UsageError(
            "specify a TPM device with --device or TPM2SH_DEVICE",
        ))?;
        #[cfg(unix)]
        let mut device = TpmDevice::new(Box::new(
            tpm2_cli::open_transport(device_path).map_err(device_err)?,
        ));
        #[cfg(windows)]
        let mut device = TpmDevice::new(match cli.pipe.as_deref() {
            Some(pipe) => Box::new(host::pipe::NamedPipe::connect(pipe)?),
            None => Box::new(host::io::open_transport().map_err(device_err)?),
        });
        run_task(
            command,
            Some(&mut device),
            vtpm_dir.as_deref(),
            auth,
            &mut stdout,
            is_tty,
        )
    })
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
