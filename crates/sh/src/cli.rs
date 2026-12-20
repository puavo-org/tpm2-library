// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

#![allow(clippy::doc_markdown)]

use crate::{
    command::{
        Activate, Algorithm, Challenge, Create, CreatePrimary, Delete, Enroll, Evict, Extend,
        Import, Load, PcrEvent, Quote, Random, Read, ResetLock, ReturnCode, Seal, Sign, Unseal,
        Verify, common::parse_auth,
    },
    task::{Auth, TaskContext},
};
use anyhow::{Context, Result};
use argh::FromArgs;
use std::{io::Write, path::PathBuf};
use strum::{Display, EnumString};
use tpm2_protocol::{basic::TpmHandle, data::TpmRh};

#[derive(Debug)]
pub(crate) struct UsageError(pub &'static str);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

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
#[cfg_attr(
    unix,
    argh(usage = "[-d <device>] [--vtpm <directory>] [-A <auth>]... [-V] <command> [<args>]")
)]
#[cfg_attr(
    windows,
    argh(usage = "[--vtpm <cache>] [-A <auth>]... [-V] <command> [<args>]")
)]
#[argh(
    description = "TPM 2.0 command-line interface",
    help_triggers("-h", "--help", "help")
)]
pub struct TopLevel {
    #[cfg(unix)]
    /// device file (default: /dev/tpmrm0)
    #[argh(
        option,
        short = 'd',
        from_str_fn(parse_path),
        default = "PathBuf::from(\"/dev/tpmrm0\")"
    )]
    pub device: PathBuf,

    /// directory for saved object contexts (default: TPM2SH_VTPM)
    #[argh(option, arg_name = "directory", from_str_fn(parse_path))]
    pub vtpm: Option<PathBuf>,

    /// handle:hex or handle:hmac:hex (repeat for each handle)
    #[argh(option, short = 'A', from_str_fn(parse_auth))]
    pub auth: Vec<(TpmHandle, Auth)>,

    /// print version information
    #[argh(switch, short = 'V')]
    pub version: bool,

    /// command to execute
    #[argh(subcommand)]
    pub command: Option<Command>,
}

#[derive(FromArgs, Debug)]
#[argh(subcommand)]
pub enum Command {
    Activate(Activate),
    Algorithm(Algorithm),
    Challenge(Challenge),
    Create(Create),
    CreatePrimary(CreatePrimary),
    Delete(Delete),
    Enroll(Enroll),
    Evict(Evict),
    Extend(Extend),
    Import(Import),
    Load(Load),
    PcrEvent(PcrEvent),
    Quote(Quote),
    Random(Random),
    Read(Read),
    ReturnCode(ReturnCode),
    ResetLock(ResetLock),
    Seal(Seal),
    #[cfg(all(target_os = "linux", feature = "selftest"))]
    Selftest(crate::selftest::Selftest),
    #[cfg(target_os = "linux")]
    Serve(crate::serve::Serve),
    Sign(Sign),
    Unseal(Unseal),
    Verify(Verify),
}

impl Command {
    pub(crate) fn dispatch(&self, run: impl FnOnce(&dyn Task) -> Result<()>) -> Result<()> {
        let task: &dyn Task = match self {
            Self::Activate(cmd) => cmd,
            Self::Algorithm(cmd) => cmd,
            Self::Challenge(cmd) => cmd,
            Self::Create(cmd) => cmd,
            Self::CreatePrimary(cmd) => cmd,
            Self::Delete(cmd) => cmd,
            Self::Enroll(cmd) => cmd,
            Self::Evict(cmd) => cmd,
            Self::Extend(cmd) => cmd,
            Self::Import(cmd) => cmd,
            Self::Load(cmd) => cmd,
            Self::PcrEvent(cmd) => cmd,
            Self::Quote(cmd) => cmd,
            Self::Random(cmd) => cmd,
            Self::Read(cmd) => cmd,
            Self::ReturnCode(cmd) => cmd,
            Self::ResetLock(cmd) => cmd,
            Self::Seal(cmd) => cmd,
            #[cfg(all(target_os = "linux", feature = "selftest"))]
            Self::Selftest(_) => {
                return Err(anyhow::anyhow!("invalid input: selftest cannot be nested"));
            }
            #[cfg(target_os = "linux")]
            Self::Serve(_) => {
                return Err(anyhow::anyhow!("invalid input: serve cannot be nested"));
            }
            Self::Sign(cmd) => cmd,
            Self::Unseal(cmd) => cmd,
            Self::Verify(cmd) => cmd,
        };
        task.validate().context(UsageError("invalid arguments"))?;
        run(task)
    }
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
