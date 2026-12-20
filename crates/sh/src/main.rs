// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

//! Manage TPM 2.0 objects, policies, and measurements on Linux and Windows.
//!
//! Device commands use the Linux resource manager or Windows TPM Base
//! Services. A context directory lets later invocations reuse a virtual handle.
//!
//! On Linux, `serve` connects the software TPM to QEMU or the kernel vTPM
//! proxy through `tpm2-service`. Its state directory holds persistent TPM keys.
//! The optional `selftest` command runs the same emulator in process without
//! opening a socket or device.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

pub mod cli;
pub mod command;
#[cfg(target_os = "linux")]
mod emulator;
pub mod error;
pub mod handle;
pub mod io;
pub mod pcr;
#[cfg(all(target_os = "linux", feature = "selftest"))]
mod selftest;
#[cfg(target_os = "linux")]
mod serve;
pub mod task;

use crate::{
    cli::{Task, TopLevel},
    command::common::build_auth_map,
    error::device_err,
    task::{TaskContext, TaskStateProgress},
};

use anyhow::{Result, anyhow};

use std::{
    collections::HashMap,
    io::IsTerminal,
    path::{Path, PathBuf},
    process,
    sync::atomic::Ordering,
    time::Duration,
};

use argh::{EarlyExit, FromArgs};
use indicatif::ProgressBar;
use tpm2_device::TpmDevice;
use zeroize::Zeroizing;

/// A global flag to signal graceful teardown of the application.
///
/// Set by the Ctrl-C handler to allow the main loop to finish its current
/// operation and perform necessary teardown (e.g., flushing TPM contexts)
/// before exiting.
pub static TEARDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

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

/// Runs one command and exits with status 130 on interruption.
fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    if ctrlc::set_handler(move || {
        TEARDOWN.store(true, Ordering::Relaxed);
    })
    .is_err()
    {
        eprintln!("CTRL-C handler failed");
        process::exit(1);
    }

    let cli = parse_cli();

    if cli.version {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return;
    }

    if cli.command.is_none() {
        eprintln!("Usage: {} [OPTIONS] <COMMAND>", env!("CARGO_PKG_NAME"));
        eprintln!();
        eprintln!("For more information, try '--help'.");
        process::exit(2);
    }

    if let Err(err) = execute_cli(cli) {
        if TEARDOWN.load(Ordering::Relaxed) {
            process::exit(130);
        }

        eprintln!("{err:#}");
        process::exit(if err.is::<cli::InvalidOption>() { 2 } else { 1 });
    }

    if TEARDOWN.load(Ordering::Relaxed) {
        process::exit(130);
    }
}

fn parse_cli() -> TopLevel {
    let mut args = std::env::args_os();
    let Some(program) = args.next() else {
        eprintln!("No program name, argv is empty");
        process::exit(1);
    };
    let command_name = Path::new(&program)
        .file_name()
        .unwrap_or(&program)
        .to_string_lossy();
    let parsed = {
        let strings = args
            .map(|arg| arg.into_string().map(Zeroizing::new))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|_| {
                eprintln!("Invalid UTF-8 in command arguments");
                process::exit(1);
            });
        let args: Vec<&str> = strings.iter().map(|arg| arg.as_str()).collect();
        TopLevel::from_args(&[&command_name], &args).map_err(|mut exit| {
            if exit.status.is_err() {
                redact_arguments(&args, &mut exit.output);
            }
            exit
        })
    };
    parsed.unwrap_or_else(|early_exit| exit_cli_parse(&command_name, &early_exit))
}

// argh echoes rejected option values, including duplicate arguments.
fn redact_arguments(args: &[&str], message: &mut String) {
    for (index, arg) in args.iter().enumerate() {
        let option = if arg.starts_with("-A") {
            "-A"
        } else {
            arg.split_once('=').map_or(*arg, |(name, _)| name)
        };
        if !matches!(
            option,
            "-A" | "--auth" | "--password" | "--data" | "--digest"
        ) {
            continue;
        }
        if option != *arg {
            if message.contains(*arg) {
                let original = Zeroizing::new(std::mem::take(message));
                *message = original.replace(*arg, &format!("{option}=<redacted>"));
            }
        } else if let Some(value) = args.get(index + 1) {
            let quoted = Zeroizing::new(format!("'{value}'"));
            if message.contains(quoted.as_str()) {
                let original = Zeroizing::new(std::mem::take(message));
                *message = original.replace(quoted.as_str(), "'<redacted>'");
            }
        }
    }
}

fn exit_cli_parse(command_name: &str, early_exit: &EarlyExit) -> ! {
    if let Ok(()) = early_exit.status {
        print!("{}", early_exit.output);
        process::exit(0);
    }

    eprint!("{}", early_exit.output);
    eprintln!("For more information, try '{command_name} --help'.");
    process::exit(2);
}

fn execute_cli(cli: TopLevel) -> Result<()> {
    let command = cli
        .command
        .as_ref()
        .ok_or_else(|| anyhow!("invalid input: missing command"))?;

    #[cfg(target_os = "linux")]
    if let cli::Command::Serve(serve) = command {
        anyhow::ensure!(
            cli.vtpm.is_none() && cli.auth.is_empty(),
            "invalid input: serve takes neither --vtpm nor --auth"
        );
        return serve.run();
    }

    #[cfg(all(target_os = "linux", feature = "selftest"))]
    if let cli::Command::Selftest(selftest) = command {
        if cli.vtpm.is_some() || !cli.auth.is_empty() {
            return Err(anyhow!(
                "invalid input: selftest manages its own vTPM cache and authorization"
            ));
        }
        return selftest.run();
    }

    let vtpm_dir = cli.vtpm.or_else(|| {
        std::env::var_os("TPM2SH_VTPM")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    });
    let auth = cli.auth;

    command.dispatch(|command| {
        let mut stdout = std::io::stdout();
        let is_tty = stdout.is_terminal();
        anyhow::ensure!(
            !is_tty || !command.requires_redirected_stdout(),
            "refusing to write binary data to a terminal; use -O or redirect stdout"
        );
        let mut device = if command.is_local() {
            None
        } else {
            #[cfg(unix)]
            let transport = tpm2_device::TpmPosixDevice::builder()
                .with_path(&cli.device)
                .with_interrupted(|| TEARDOWN.load(Ordering::Relaxed))
                .build()
                .map_err(device_err)?;
            #[cfg(windows)]
            let transport = tpm2_device::TpmTbsDevice::open().map_err(device_err)?;
            Some(TpmDevice::new(Box::new(transport)))
        };
        run_task(
            command,
            device.as_mut(),
            vtpm_dir.as_deref(),
            build_auth_map(auth)?,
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
    let progress: Option<Box<dyn TaskStateProgress>> = if is_tty {
        Some(Box::new(CliProgress(ProgressBar::new_spinner())))
    } else {
        None
    };

    let mut job = TaskContext::new(device, vtpm_dir, progress, auth_map)?;
    command.run(&mut job, writer, is_tty)
}
