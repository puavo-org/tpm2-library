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

/// Runs one command and exits with status 130 on interruption. A server
/// stopped by a signal exits with status 0.
fn main() -> process::ExitCode {
    let cli = parse_cli();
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
                process::exit(2);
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
    eprintln!("Try '{command_name} --help'.");
    process::exit(2);
}

fn execute_cli(cli: TopLevel) -> Result<()> {
    #[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
    {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        #[cfg(feature = "aws-lc-fips")]
        {
            ensure!(openssl::fips::enabled(), "AWS-LC FIPS mode is not active");
            ensure!(provider.fips(), "rustls FIPS mode is not active");
        }
        provider
            .install_default()
            .map_err(|_| anyhow::anyhow!("rustls provider already installed"))?;
    }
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
            host::io::open_transport(device_path).map_err(device_err)?,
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

/// A logger configured by `RUST_LOG` with `info` as the default level.
fn log_builder() -> env_logger::Builder {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
}

/// Set [`TEARDOWN`] on SIGINT, SIGTERM or SIGHUP.
///
/// The handler runs on its own thread, so `serve` installs it only after
/// forking, before the child reports readiness.
fn handle_signals() -> Result<()> {
    ctrlc::set_handler(|| TEARDOWN.store(true, Ordering::Relaxed))
        .context("cannot install the signal handler")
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
