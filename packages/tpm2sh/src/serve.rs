// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
use crate::host::daemon::{self, Daemon};
use crate::{
    cli::UsageError,
    host::serve::Endpoint,
    service::{PersistentService, Profile},
};
use anyhow::{Context, Result};
use argh::FromArgs;
use std::path::PathBuf;

/// Run the internal software TPM.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "serve", help_triggers("-h", "--help", "help"))]
#[cfg_attr(
    target_os = "linux",
    argh(
        usage = "[options] --state <dir> (-s <path> | --vtpm-proxy) [--daemon [--pid-file <file>]] <profile>"
    )
)]
#[cfg_attr(
    target_os = "macos",
    argh(usage = "[options] --state <dir> --socket <path> <profile>")
)]
#[cfg_attr(
    windows,
    argh(usage = "[options] --state <dir> --pipe <name> <profile>")
)]
pub struct Serve {
    /// chip profile (KDL file)
    #[argh(positional)]
    profile: PathBuf,
    /// persistent state directory
    #[argh(option, arg_name = "directory")]
    state: PathBuf,
    #[cfg(target_os = "linux")]
    /// QEMU control socket
    #[argh(option, short = 's', arg_name = "path")]
    socket: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    /// QEMU control socket
    #[argh(option, short = 's', arg_name = "path")]
    socket: PathBuf,
    #[cfg(windows)]
    /// local named pipe (name only, without the pipe namespace prefix)
    #[argh(option, arg_name = "name")]
    pipe: String,
    #[cfg(target_os = "linux")]
    /// create a Linux TPM device instead of a socket
    #[argh(switch)]
    vtpm_proxy: bool,
    /// manufacturer CA certificate (PEM, new state only)
    #[argh(option, arg_name = "file")]
    ca_cert: Option<PathBuf>,
    /// manufacturer CA key (PEM, new state only)
    #[argh(option, arg_name = "file")]
    ca_key: Option<PathBuf>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    /// issue Startup(CLEAR) on QEMU cold boot
    #[argh(switch)]
    startup_clear: bool,
    #[cfg(target_os = "linux")]
    /// detach from the terminal and log to syslog
    #[argh(switch)]
    daemon: bool,
    #[cfg(target_os = "linux")]
    /// write the daemon PID to a file
    #[argh(option, arg_name = "file")]
    pid_file: Option<PathBuf>,
}

impl Serve {
    fn validate(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            anyhow::ensure!(
                self.socket.is_some() != self.vtpm_proxy,
                UsageError("supply exactly one of --socket and --vtpm-proxy")
            );
            anyhow::ensure!(
                !self.startup_clear || self.socket.is_some(),
                UsageError("--startup-clear requires --socket")
            );
            anyhow::ensure!(
                self.daemon || self.pid_file.is_none(),
                UsageError("--pid-file requires --daemon")
            );
        }
        anyhow::ensure!(
            !self.state.as_os_str().is_empty(),
            UsageError("empty --state directory")
        );
        anyhow::ensure!(
            self.ca_cert.is_some() == self.ca_key.is_some(),
            UsageError("supply --ca-cert and --ca-key together")
        );
        Ok(())
    }

    fn endpoint(&self) -> Result<Endpoint> {
        #[cfg(target_os = "linux")]
        let endpoint = match self.socket.as_deref() {
            Some(socket) => Endpoint::qemu(socket),
            None => Endpoint::vtpm_proxy(),
        };
        #[cfg(target_os = "macos")]
        let endpoint = Endpoint::qemu(&self.socket);
        #[cfg(windows)]
        let endpoint = Endpoint::pipe(&self.pipe);
        endpoint
    }

    pub(crate) fn run(&self) -> Result<()> {
        self.validate()?;
        let profile = Profile::read(&self.profile)?;
        #[cfg(target_os = "linux")]
        {
            daemon::init_logger()?;
            if !self.daemon {
                crate::TEARDOWN.install()?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            crate::log_builder()
                .try_init()
                .context("cannot install the logger")?;
            crate::TEARDOWN.install()?;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let startup_clear = self.startup_clear;
        #[cfg(windows)]
        let startup_clear = true;
        let directory = &self.state;
        let issuer = self.ca_cert.as_deref().zip(self.ca_key.as_deref());
        let mut service = PersistentService::open(directory, startup_clear, profile, issuer)
            .with_context(|| format!("cannot open TPM state in {}", directory.display()))?;
        let endpoint = self.endpoint()?;
        let mut prepare = || -> Result<()> {
            service
                .commit()
                .with_context(|| format!("cannot commit TPM state in {}", directory.display()))?;
            #[cfg(target_os = "linux")]
            endpoint.announce()?;
            Ok(())
        };
        #[cfg(target_os = "linux")]
        if self.daemon {
            let _daemon = Daemon::detach(self.pid_file.as_deref(), prepare)?;
            return endpoint
                .run(&mut service)
                .inspect_err(|err| log::error!("{err:#}"));
        }
        prepare()?;
        endpoint.run(&mut service)
    }
}
