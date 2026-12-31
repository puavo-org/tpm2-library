// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! A [`TpmTransport`] for Unix, backed by a TPM character device.

use nix::{
    fcntl,
    poll::{PollFd, PollFlags, poll},
};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::fd::AsFd,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::{
    TpmDeviceError, TpmTransport,
    transport::{TPM_HEADER_SIZE, frame_size, write_frame},
};
use tpm2_protocol::{TpmError, constant::TPM_MAX_COMMAND_SIZE};
use zeroize::Zeroize;

impl From<nix::Error> for TpmDeviceError {
    fn from(err: nix::Error) -> Self {
        Self::Io(std::io::Error::from_raw_os_error(err as i32))
    }
}

/// A [`TpmTransport`] backed by a Linux TPM character device.
pub struct TpmPosixDevice {
    file: File,
    interrupted: Box<dyn Fn() -> bool>,
    timeout: Duration,
}

impl TpmPosixDevice {
    /// Creates a new builder for a `TpmPosixDevice`.
    #[must_use]
    pub fn builder() -> TpmPosixDeviceBuilder {
        TpmPosixDeviceBuilder::default()
    }

    fn receive(&mut self, buf: &mut [u8], timeout_ms: u16) -> Result<usize, TpmDeviceError> {
        let fd = self.file.as_fd();
        let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];

        let num_events = match poll(&mut fds, timeout_ms) {
            Ok(num) => num,
            Err(nix::Error::EINTR) => return Ok(0),
            Err(e) => return Err(e.into()),
        };

        if num_events == 0 {
            return Ok(0);
        }

        let revents = fds[0].revents().unwrap_or(PollFlags::empty());

        if revents.intersects(PollFlags::POLLERR | PollFlags::POLLNVAL) {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }

        if revents.contains(PollFlags::POLLIN) {
            match self.file.read(buf) {
                Ok(0) => Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()),
                Ok(n) => Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(0),
                Err(e) => Err(e.into()),
            }
        } else if revents.contains(PollFlags::POLLHUP) {
            Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into())
        } else {
            Ok(0)
        }
    }

    fn receive_frame(&mut self, buf: &mut [u8]) -> Result<usize, TpmDeviceError> {
        let start_time = Instant::now();
        let mut total_size: Option<usize> = None;
        let mut used = 0;

        loop {
            if (self.interrupted)() {
                return Err(TpmDeviceError::Interrupted);
            }
            let remaining = self.timeout.saturating_sub(start_time.elapsed());
            if remaining.is_zero() {
                return Err(TpmDeviceError::Timeout);
            }

            // Round up to avoid polling with zero wait. Cap the wait to check cancellation.
            let poll_timeout_ms = remaining.as_nanos().div_ceil(1_000_000).min(100) as u16;
            used += self.receive(&mut buf[used..], poll_timeout_ms)?;
            if start_time.elapsed() >= self.timeout {
                return Err(TpmDeviceError::Timeout);
            }
            if total_size.is_none() && used >= TPM_HEADER_SIZE {
                total_size = Some(frame_size(&buf[..used])?);
            }

            if let Some(size) = total_size {
                if used == size {
                    return Ok(size);
                }
                if used > size {
                    return Err(TpmDeviceError::Unmarshal(TpmError::TrailingData {
                        offset: size,
                        actual: used - size,
                    }));
                }
            }
        }
    }
}

impl TpmTransport for TpmPosixDevice {
    fn send(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError> {
        write_frame(&mut self.file, frame)
    }

    fn recv(&mut self, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError> {
        buf.as_mut_slice().zeroize();
        buf.resize(TPM_MAX_COMMAND_SIZE, 0);
        let size = self.receive_frame(buf).inspect_err(|_| buf.zeroize())?;
        buf.truncate(size);
        Ok(())
    }
}

/// Opens a [`TpmPosixDevice`]. Defaults to `/dev/tpmrm0`, a two-minute
/// receive timeout and no cancellation.
pub struct TpmPosixDeviceBuilder {
    path: PathBuf,
    timeout: Duration,
    interrupted: Box<dyn Fn() -> bool>,
}

impl Default for TpmPosixDeviceBuilder {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/dev/tpmrm0"),
            timeout: Duration::from_mins(2),
            interrupted: Box::new(|| false),
        }
    }
}

impl TpmPosixDeviceBuilder {
    /// Sets the device file path.
    #[must_use]
    pub fn with_path<P: AsRef<Path>>(mut self, path: P) -> Self {
        self.path = path.as_ref().to_path_buf();
        self
    }

    /// Sets the time limit for receiving one complete frame. This does not
    /// limit the time spent opening the device or sending a command.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the interruption check callback.
    #[must_use]
    pub fn with_interrupted<F>(mut self, handler: F) -> Self
    where
        F: Fn() -> bool + 'static,
    {
        self.interrupted = Box::new(handler);
        self
    }

    /// Opens the TPM character device and constructs the [`TpmPosixDevice`].
    ///
    /// # Errors
    ///
    /// Returns [`Io`](crate::TpmDeviceError::Io) when the device file cannot be
    /// opened or when configuring the file descriptor flags fails.
    pub fn build(self) -> Result<TpmPosixDevice, TpmDeviceError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(TpmDeviceError::Io)?;

        let fd = file.as_fd();
        let flags = fcntl::fcntl(fd, fcntl::FcntlArg::F_GETFL)?;
        let mut oflags = fcntl::OFlag::from_bits_truncate(flags);
        oflags.insert(fcntl::OFlag::O_NONBLOCK);
        fcntl::fcntl(fd, fcntl::FcntlArg::F_SETFL(oflags))?;

        Ok(TpmPosixDevice {
            file,
            interrupted: self.interrupted,
            timeout: self.timeout,
        })
    }
}
