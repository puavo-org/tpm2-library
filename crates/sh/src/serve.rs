// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    TEARDOWN,
    cli::UsageError,
    emulator::{PersistentEmulator, Profile},
};
use anyhow::{Context, Result};
use argh::FromArgs;
use std::{
    io::{self, Write},
    path::PathBuf,
};
use tpm2_service::{qemu::Qemu, vtpm_proxy::VtpmProxy};

/// Run the emulator.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "serve",
    usage = "[options] --state <dir> (-s <path> | --vtpm-proxy) <profile>",
    help_triggers("-h", "--help", "help")
)]
pub struct Serve {
    /// chip profile (JSON)
    #[argh(positional)]
    profile: String,
    /// persistent state directory
    #[argh(option, arg_name = "directory")]
    state: PathBuf,
    /// QEMU control socket
    #[argh(option, short = 's', arg_name = "path")]
    socket: Option<PathBuf>,
    /// create a Linux TPM device instead of a socket
    #[argh(switch)]
    vtpm_proxy: bool,
    /// manufacturer CA certificate (PEM, new state only)
    #[argh(option, arg_name = "file")]
    ca_cert: Option<PathBuf>,
    /// manufacturer CA key (PEM, new state only)
    #[argh(option, arg_name = "file")]
    ca_key: Option<PathBuf>,
    /// issue Startup(CLEAR) on QEMU cold boot
    #[argh(switch)]
    startup_clear: bool,
}

impl Serve {
    fn validate(&self) -> Result<Profile> {
        anyhow::ensure!(
            self.socket.is_some() != self.vtpm_proxy,
            "supply exactly one of --socket and --vtpm-proxy"
        );
        anyhow::ensure!(
            !self.startup_clear || self.socket.is_some(),
            "--startup-clear requires --socket"
        );
        anyhow::ensure!(
            !self.state.as_os_str().is_empty(),
            "empty --state directory"
        );
        anyhow::ensure!(
            self.ca_cert.is_some() == self.ca_key.is_some(),
            "supply --ca-cert and --ca-key together"
        );
        self.profile.parse()
    }

    pub(crate) fn run(&self) -> Result<()> {
        let profile = self.validate().context(UsageError("invalid arguments"))?;
        let directory = &self.state;
        let issuer = self.ca_cert.as_deref().zip(self.ca_key.as_deref());
        let mut emulator = PersistentEmulator::open(directory, self.startup_clear, profile, issuer)
            .with_context(|| format!("cannot open emulator state in {}", directory.display()))?;
        if let Some(socket) = &self.socket {
            return Qemu::serve(socket, &mut emulator, &TEARDOWN)
                .with_context(|| format!("cannot serve QEMU on {}", socket.display()));
        }
        let (proxy, device) = VtpmProxy::create().context("cannot create TPM via /dev/vtpmx")?;
        writeln!(io::stdout().lock(), "/dev/tpm{}", device.number)?;
        proxy
            .run(&mut emulator, &TEARDOWN)
            .context("serving Linux vTPM proxy")
    }
}
