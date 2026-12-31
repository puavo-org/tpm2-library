// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

//! Application startup and TPM access shared by `tpm2sh` and `tpm2cd`.
//!
//! Use [`parse_cli`] at the process entry point. For an optional TPM target,
//! use [`Device`] as the `argh` option type and `Device::default()` if omitted.
//! [`Device::specified`] distinguishes an explicit choice from that default.
//!
//! ```no_run
//! use tpm2_cli::{Device, check_backend};
//!
//! fn list_algorithms(target: Device) -> anyhow::Result<()> {
//!     check_backend()?;
//!     #[cfg(unix)]
//!     let mut device = target.open("MY_APP_DEVICE")?;
//!     #[cfg(windows)]
//!     let mut device = target.open()?;
//!
//!     for property in device.fetch_algorithm_properties()? {
//!         println!("{property:?}");
//!     }
//!     Ok(())
//! }
//! ```
//!
//! On Unix the argument to [`Device::open`] names an environment variable,
//! not a device path. Only Linux supplies a default path. On Windows the
//! argument-free method opens a local named pipe or TPM Base Services.
//!
//! Use [`read_secret`] for bounded input from a helper, stdin or a terminal.
//! [`PinIndex::inspect`] distinguishes an absent PIN index from one that
//! still needs its first write or has been written. The `openssl` feature
//! enables the `openpgp` module for certificate and subkey selection.

#![deny(clippy::all, clippy::pedantic)]

mod device;
#[cfg(feature = "openssl")]
pub mod openpgp;
mod pin;
mod primary;
mod secret;
#[cfg(windows)]
#[path = "host/windows/storage.rs"]
mod storage;
#[cfg_attr(unix, path = "host/posix/terminal.rs")]
#[cfg_attr(windows, path = "host/windows/terminal.rs")]
mod terminal;
#[cfg(windows)]
mod windows;
use anyhow::{Context, Result};
use argh::{EarlyExit, FromArgs};
pub use device::{Device, DeviceError};
pub use pin::{PinIndex, PinIndexState};
pub use primary::{default_symmetric, storage_primary_command, storage_primary_template};
pub use secret::{SecretCommand, prompt_secret, read_secret};
use std::{
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(windows)]
pub use storage::{PrivateStateDirectory, check_private_volume};
#[cfg(windows)]
pub use windows::{PipeStream, PrivateDescriptor, pipe_path};
use zeroize::Zeroizing;

/// Graceful shutdown state shared by the CLI commands.
pub struct Teardown(AtomicBool);

impl Teardown {
    const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Requests shutdown so loops can flush state and exit.
    pub fn request(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    /// Returns `true` after shutdown has been requested.
    #[must_use]
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Borrows the flag for host adapters that take an atomic shutdown flag.
    #[must_use]
    pub fn as_atomic(&self) -> &AtomicBool {
        &self.0
    }

    /// Installs a process-wide handler that requests shutdown.
    ///
    /// On Unix it handles `SIGINT`, `SIGTERM` and `SIGHUP`. The handler runs
    /// on its own thread, so a daemon should install it after forking.
    ///
    /// # Errors
    /// Returns an error if the process cannot install the handler.
    pub fn install(&'static self) -> Result<()> {
        ctrlc::set_handler(|| self.request()).context("cannot install the signal handler")
    }
}

/// Process shutdown flag used by `tpm2sh` and `tpm2cd`.
pub static TEARDOWN: Teardown = Teardown::new();

/// An invalid command-line invocation.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("{0}")]
pub struct UsageError(pub &'static str);

fn program_name(program: &std::ffi::OsStr) -> std::borrow::Cow<'_, str> {
    Path::new(program)
        .file_name()
        .unwrap_or(program)
        .to_string_lossy()
}

/// Report a command failure and map it to an exit status.
///
/// Usage errors print the message and a `--help` hint and select status 2;
/// other errors print the error chain and select status 1.
pub fn report_error(err: &anyhow::Error) -> process::ExitCode {
    if err.is::<UsageError>() {
        eprintln!("{err:#}");
        let program = std::env::args_os().next();
        let name = program
            .as_deref()
            .map_or_else(|| "tpm2".into(), program_name);
        eprintln!("Try '{name} --help'.");
        process::ExitCode::from(2)
    } else {
        eprintln!("Error: {err:#}");
        process::ExitCode::FAILURE
    }
}

/// Parse process arguments, exiting on help (status 0) or usage errors (2).
///
/// An empty argument vector exits with status 1. Parse diagnostics redact
/// values for specific options used by `tpm2sh` and `tpm2cd`. Do not pass
/// secrets on the command line; use [`read_secret`] instead.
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
            "-A" | "--auth"
                | "--auth-cmd"
                | "--parent-auth-cmd"
                | "--password"
                | "--password-cmd"
                | "--passphrase-cmd"
                | "--data"
                | "--digest"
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

/// A logger configured by `RUST_LOG` with `info` as the default level.
#[must_use]
pub fn log_builder() -> env_logger::Builder {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
}
