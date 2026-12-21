// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    cli::UsageError,
    host::{
        daemon::{self, Daemon},
        serve::Endpoint,
    },
    service::{PersistentService, Profile},
};
use anyhow::{Context, Result};
use argh::FromArgs;
use std::path::PathBuf;

/// Run the internal software TPM.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "serve",
    usage = "[options] --state <dir> (-s <path> | --vtpm-proxy) [-d [--pid-file <file>]] <profile>",
    help_triggers("-h", "--help", "help")
)]
pub struct Serve {
    /// chip profile (KDL file)
    #[argh(positional)]
    profile: PathBuf,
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
    /// detach from the terminal and log to syslog
    #[argh(switch, short = 'd')]
    daemon: bool,
    /// write the daemon PID to a file
    #[argh(option, arg_name = "file")]
    pid_file: Option<PathBuf>,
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
        anyhow::ensure!(
            self.daemon || self.pid_file.is_none(),
            "--pid-file requires --daemon"
        );
        Profile::read(&self.profile)
    }

    /// Run in the foreground or as a daemon. A stop requested by a signal
    /// is a successful exit.
    pub(crate) fn run(&self) -> Result<()> {
        let profile = self.validate().context(UsageError("invalid arguments"))?;
        daemon::init_logger()?;
        if !self.daemon {
            crate::handle_signals()?;
        }
        let directory = &self.state;
        let issuer = self.ca_cert.as_deref().zip(self.ca_key.as_deref());
        let mut service =
            PersistentService::open(directory, self.startup_clear, profile, issuer)
                .with_context(|| format!("cannot open TPM state in {}", directory.display()))?;
        let endpoint = Endpoint::open(self.socket.as_deref())?;
        if !self.daemon {
            return endpoint.run(&mut service);
        }
        let _daemon = Daemon::detach(self.pid_file.as_deref())?;
        crate::handle_signals()?;
        endpoint
            .run(&mut service)
            .inspect_err(|err| log::error!("{err:#}"))
    }
}
