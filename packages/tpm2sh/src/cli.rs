// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

#![allow(clippy::doc_markdown)]

use crate::{
    command::{self, common::HandleAuth},
    task::TaskContext,
};
use anyhow::{Context, Result};
use argh::FromArgs;
use std::{io::Write, path::PathBuf};
use strum::{Display, EnumString};
use tpm2_protocol::data::TpmRh;

pub(crate) use tpm2_cli::UsageError;

/// A subcommand of the main CLI application.
pub trait Task {
    /// Runs a command.
    ///
    /// # Errors
    ///
    /// Returns an error if the execution fails.
    fn run(&self, job: &mut TaskContext, writer: &mut dyn Write, is_tty: bool) -> Result<()>;

    /// Validates command-line arguments before opening a TPM device.
    ///
    /// # Errors
    ///
    /// Returns an error if argument validation fails.
    fn validate(&self) -> Result<()> {
        Ok(())
    }

    /// Whether this invocation requires a non-terminal standard output.
    #[must_use]
    fn requires_redirected_stdout(&self) -> bool {
        false
    }

    /// Returns `true` if the command can be run without a TPM device.
    #[must_use]
    fn is_local(&self) -> bool {
        false
    }
}

fn parse_path(value: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err("empty path".into());
    }
    Ok(value.into())
}

/// TPM 2.0 command-line interface.
#[derive(FromArgs, Debug)]
#[argh(
    usage = "[options] <command> [<args>...] | -V",
    help_triggers("-h", "--help", "help")
)]
pub struct TopLevel {
    #[cfg(unix)]
    #[cfg_attr(
        target_os = "linux",
        argh(description = "TPM device path (default: TPM2SH_DEVICE or /dev/tpmrm0)")
    )]
    #[cfg_attr(
        not(target_os = "linux"),
        argh(description = "TPM device path (default: TPM2SH_DEVICE)")
    )]
    #[argh(
        option,
        short = 'd',
        arg_name = "path",
        default = "tpm2_cli::Device::default()"
    )]
    pub device: tpm2_cli::Device,
    #[cfg(windows)]
    /// connect to a local software TPM named pipe instead of Windows TBS
    #[argh(
        option,
        long = "pipe",
        arg_name = "name",
        default = "tpm2_cli::Device::default()"
    )]
    pub device: tpm2_cli::Device,

    /// context directory (default: TPM2SH_VTPM)
    #[argh(option, arg_name = "directory", from_str_fn(parse_path))]
    pub vtpm: Option<PathBuf>,

    #[argh(
        option,
        short = 'A',
        long = "auth-cmd",
        arg_name = "source",
        description = "authorize an existing handle: handle[:hmac][:hex]=command (once per handle)"
    )]
    pub auth: Vec<HandleAuth>,

    /// print version
    #[argh(switch, short = 'V')]
    pub version: bool,

    /// command to execute
    #[argh(subcommand)]
    pub command: Option<Command>,
}

macro_rules! commands {
    (@task $cmd:ident, $name:literal) => {{
        let _ = $cmd;
        anyhow::bail!("invalid input: {} cannot be nested", $name);
    }};
    (@task $cmd:ident) => { $cmd };

    ($($(#[$attr:meta])* $variant:ident($payload:ty) $(=> $top_level:literal)?,)*) => {
        #[derive(FromArgs, Debug)]
        #[argh(subcommand)]
        pub enum Command {
            $($(#[$attr])* $variant($payload),)*
        }

        impl Command {
            pub(crate) fn validated_task(&self, auth: &[HandleAuth]) -> Result<&dyn Task> {
                let task: &dyn Task = match self {
                    $($(#[$attr])* Self::$variant(cmd) => commands!(@task cmd $(, $top_level)?),)*
                };
                task.validate().context(UsageError("invalid arguments"))?;
                HandleAuth::validate_targets(auth).context(UsageError("invalid arguments"))?;
                Ok(task)
            }
        }
    };
}

commands! {
    Activate(command::Activate),
    Algorithm(command::Algorithm),
    Challenge(command::Challenge),
    Create(command::Create),
    CreatePrimary(command::CreatePrimary),
    Delete(command::Delete),
    Enroll(command::Enroll),
    Evict(command::Evict),
    Extend(command::Extend),
    Import(command::Import),
    Load(command::Load),
    PcrEvent(command::PcrEvent),
    Pin(command::Pin),
    Quote(command::Quote),
    Random(command::Random),
    Read(command::Read),
    ResetLock(command::ResetLock),
    ReturnCode(command::ReturnCode),
    Seal(command::Seal),
    #[cfg(all(target_os = "linux", feature = "selftest"))]
    Selftest(crate::selftest::Selftest) => "selftest",
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Serve(crate::serve::Serve) => "serve",
    Sign(command::Sign),
    Unseal(command::Unseal),
    Verify(command::Verify),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
pub enum Hierarchy {
    #[default]
    Owner,
    Platform,
    Endorsement,
    Null,
}

impl From<Hierarchy> for TpmRh {
    fn from(h: Hierarchy) -> Self {
        match h {
            Hierarchy::Owner => TpmRh::Owner,
            Hierarchy::Platform => TpmRh::Platform,
            Hierarchy::Endorsement => TpmRh::Endorsement,
            Hierarchy::Null => TpmRh::Null,
        }
    }
}
