// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

//! Application startup and TPM access shared by tpm2sh and tpm2cd.

#![deny(clippy::all, clippy::pedantic)]

mod primary;
use anyhow::{Context, Result};
use argh::{EarlyExit, FromArgs};
pub use primary::{default_symmetric, storage_primary_template};
use std::{
    path::{Path, PathBuf},
    process,
    sync::atomic::Ordering,
};
use zeroize::Zeroizing;

/// A global flag to signal graceful teardown of the application.
///
/// Set by the Ctrl-C handler to allow the main loop to finish its current
/// operation and perform necessary teardown (e.g., flushing TPM contexts)
/// before exiting.
pub static TEARDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// An invalid command-line invocation.
#[derive(Debug, Clone, Copy)]
pub struct UsageError(pub &'static str);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for UsageError {}

fn program_name(program: &std::ffi::OsStr) -> String {
    Path::new(program)
        .file_name()
        .unwrap_or(program)
        .to_string_lossy()
        .into_owned()
}

/// Report a command failure and map it to an exit status.
///
/// Usage errors print the message and a `--help` hint and select status 2;
/// other errors print the error chain and select status 1.
pub fn report_error(err: &anyhow::Error) -> process::ExitCode {
    if err.is::<UsageError>() {
        eprintln!("{err:#}");
        let name = std::env::args_os()
            .next()
            .map_or_else(|| "tpm2".to_owned(), |program| program_name(&program));
        eprintln!("Try '{name} --help'.");
        process::ExitCode::from(2)
    } else {
        eprintln!("Error: {err:#}");
        process::ExitCode::FAILURE
    }
}

/// Parse process arguments, reporting usage errors without exposing secrets.
#[must_use]
pub fn parse_cli<T: FromArgs>() -> T {
    let mut args = std::env::args_os();
    let Some(program) = args.next() else {
        eprintln!("No program name, argv is empty");
        process::exit(1);
    };
    let command_name = program_name(&program);
    let parsed = {
        let strings = args
            .map(|arg| arg.into_string().map(Zeroizing::new))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|_| {
                eprintln!("Invalid UTF-8 in command arguments");
                eprintln!("Try '{command_name} --help'.");
                process::exit(2);
            });
        let args: Vec<&str> = strings.iter().map(|arg| arg.as_str()).collect();
        T::from_args(&[&command_name], &args).map_err(|mut exit| {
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

/// Check the configured cryptographic backend before opening a device.
///
/// # Errors
/// Returns an error if the requested FIPS mode is inactive.
pub fn check_backend() -> Result<()> {
    #[cfg(feature = "aws-lc-fips")]
    anyhow::ensure!(openssl::fips::enabled(), "AWS-LC FIPS mode is not active");
    Ok(())
}

/// Read a nonempty path from the environment without requiring UTF-8.
#[must_use]
pub fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

/// Resolve an explicit device path, an environment override or the Linux default.
#[cfg(unix)]
#[must_use]
pub fn device_path(path: Option<PathBuf>, env: &str) -> Option<PathBuf> {
    path.or_else(|| env_path(env))
        .or_else(|| cfg!(target_os = "linux").then(|| PathBuf::from("/dev/tpmrm0")))
}

/// Open an interruptible TPM device.
///
/// # Errors
/// Returns the transport error if the device cannot be opened.
#[cfg(unix)]
pub fn open_transport(
    path: &Path,
) -> Result<tpm2_device::TpmPosixDevice, tpm2_device::TpmDeviceError> {
    tpm2_device::TpmPosixDevice::builder()
        .with_path(path)
        .with_interrupted(|| TEARDOWN.load(Ordering::Relaxed))
        .build()
}

/// A logger configured by `RUST_LOG` with `info` as the default level.
#[must_use]
pub fn log_builder() -> env_logger::Builder {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
}

/// Set [`TEARDOWN`] on SIGINT, SIGTERM or SIGHUP.
///
/// The handler runs on its own thread, so `serve` installs it only after
/// forking, before the child reports readiness.
///
/// # Errors
/// Returns an error if the process cannot install the handler.
pub fn handle_signals() -> Result<()> {
    ctrlc::set_handler(|| TEARDOWN.store(true, Ordering::Relaxed))
        .context("cannot install the signal handler")
}
