// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Detach `serve` from the terminal and log to syslog.

use anyhow::{Context, Result};
use rustix::{
    process::{Pid, WaitOptions, chdir, setsid, waitpid},
    stdio::{dup2_stderr, dup2_stdin, dup2_stdout},
};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicBool, Ordering},
};

/// A process detached from its terminal. Dropping it removes the PID file.
pub(crate) struct Daemon {
    pid_file: Option<PathBuf>,
}

impl Daemon {
    /// Fork and return in the child once it has a new session, `/` as its
    /// working directory, its PID in `pid_file`, a signal handler installed,
    /// and standard streams on `/dev/null`. The parent exits with status 0
    /// when the child is ready. Otherwise it waits for the child to report the
    /// failure on the original standard error and exits with status 1.
    ///
    /// The caller must be single-threaded. `prepare` runs in the child before
    /// it redirects stdout and stderr and signals readiness.
    pub(crate) fn detach(
        pid_file: Option<&Path>,
        prepare: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let null = File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .context("cannot open /dev/null")?;
        let pid_file = pid_file.map(std::path::absolute).transpose()?;
        let (mut ready_reader, mut ready_writer) = io::pipe()?;
        io::stdout().flush()?;
        // SAFETY: The process is single-threaded, so the child inherits a
        // consistent address space and may continue running Rust code.
        match unsafe { libc::fork() } {
            -1 => return Err(io::Error::last_os_error()).context("cannot fork"),
            0 => (),
            child => {
                drop(ready_writer);
                if ready_reader.read_exact(&mut [0]).is_ok() {
                    // Skip destructors: the child owns the socket and the state.
                    process::exit(0);
                }
                // Let the child finish reporting the failure.
                let _ = waitpid(Pid::from_raw(child), WaitOptions::empty());
                process::exit(1);
            }
        }
        drop(ready_reader);
        setsid().context("cannot create a session")?;
        chdir("/").context("cannot change directory to /")?;
        let mut daemon = Self { pid_file: None };
        if let Some(path) = pid_file {
            let mut file = File::create_new(&path)
                .with_context(|| format!("cannot create {}", path.display()))?;
            let path = daemon.pid_file.insert(path);
            writeln!(file, "{}", process::id())
                .with_context(|| format!("cannot write {}", path.display()))?;
        }
        crate::TEARDOWN.install()?;
        dup2_stdin(&null)?;
        prepare()?;
        dup2_stdout(&null)?;
        // SAFETY: The identifier is a static C string.
        unsafe { libc::openlog(c"tpm2sh".as_ptr(), libc::LOG_PID, libc::LOG_DAEMON) };
        SYSLOG.store(true, Ordering::Relaxed);
        dup2_stderr(&null)?;
        ready_writer.write_all(&[1])?;
        Ok(daemon)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(path) = &self.pid_file
            && let Err(err) = fs::remove_file(path)
        {
            log::warn!("cannot remove {}: {err}", path.display());
        }
    }
}

static SYSLOG: AtomicBool = AtomicBool::new(false);

/// A logger that writes records accepted by `RUST_LOG` to standard error
/// until [`Daemon::detach`] switches it to syslog.
struct Logger(env_logger::Logger);

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        self.0.enabled(metadata)
    }

    fn log(&self, record: &log::Record) {
        if !SYSLOG.load(Ordering::Relaxed) {
            self.0.log(record);
            return;
        }
        if !self.0.matches(record) {
            return;
        }
        let priority = match record.level() {
            log::Level::Error => libc::LOG_ERR,
            log::Level::Warn => libc::LOG_WARNING,
            log::Level::Info => libc::LOG_INFO,
            log::Level::Debug | log::Level::Trace => libc::LOG_DEBUG,
        };
        let message = record.args().to_string().replace('\0', "\\0");
        let Ok(message) = CString::new(message) else {
            return;
        };
        // SAFETY: Both arguments are NUL-terminated and "%s" consumes one.
        unsafe { libc::syslog(priority, c"%s".as_ptr(), message.as_ptr()) };
    }

    fn flush(&self) {
        self.0.flush();
    }
}

/// Install the server logger. The default level is `info`.
pub(crate) fn init_logger() -> Result<()> {
    let logger = crate::log_builder().build();
    log::set_max_level(logger.filter());
    log::set_boxed_logger(Box::new(Logger(logger))).context("cannot install the logger")
}
