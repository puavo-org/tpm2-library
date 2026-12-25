// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Linux TPM 2.0 proxy devices (`tpm_vtpm_proxy`).
//!
//! Prepare the engine before creating the device. The kernel starts probing
//! immediately and issues `Startup(CLEAR)` if the TPM requires initialization.
//! Creation assigns a device number; registration finishes asynchronously.
//!
//! ```no_run
//! use std::sync::atomic::AtomicBool;
//! use tpm2_service::{TpmEngine, vtpm_proxy::{VtpmProxy, VtpmProxyError}};
//!
//! fn serve<E: TpmEngine>(engine: &mut E, stop: &AtomicBool) -> Result<(), VtpmProxyError>
//! where
//!     E::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
//! {
//!     let (proxy, device) = VtpmProxy::create()?;
//!     eprintln!("/dev/tpm{}", device.number);
//!     proxy.run(engine, stop)
//! }
//! ```
//!
//! A privileged manager can convert the proxy into an `OwnedFd` and pass it
//! to a worker using `SCM_RIGHTS`. The worker calls [`VtpmProxy::from_fd`]
//! before the first request. Use a single reader and close the manager's copy
//! after transfer. The last close unregisters the TPM.

extern crate std;

use crate::{TpmEngine, TpmLocality, TpmService, TpmServiceError};
use core::sync::atomic::AtomicBool;
use rustix::{
    event::{PollFd, PollFlags},
    io::{FdFlags, fcntl_setfd, read, retry_on_intr, write},
    ioctl::{Opcode, Updater, ioctl, opcode},
};
use std::{
    boxed::Box,
    error::Error,
    fs::File,
    io,
    os::fd::{FromRawFd, OwnedFd, RawFd},
};
use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase, TpmSt},
    frame::TpmResponse,
};
use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
#[derive(Default)]
struct NewDevice {
    flags: u32,
    tpm_num: u32,
    fd: u32,
    major: u32,
    minor: u32,
}

/// Client device assigned by `VTPM_PROXY_IOC_NEW_DEV`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VtpmDevice {
    /// Numeric suffix of `/dev/tpmN`.
    pub number: u32,
    /// Device major number for the raw TPM character device.
    pub major: u32,
    /// Device minor number for the raw TPM character device.
    pub minor: u32,
}

/// Failure serving the kernel. TPM rejections are replies, not host errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VtpmProxyError {
    /// The kernel rejected an operation or closed the endpoint.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The TPM engine could not complete a command.
    #[error("TPM engine failed: {0}")]
    Engine(#[source] Box<dyn Error + Send + Sync>),
    /// The engine returned a malformed reply.
    #[error(transparent)]
    Protocol(#[from] TpmError),
}

impl<E: Into<Box<dyn Error + Send + Sync>>> From<TpmServiceError<E>> for VtpmProxyError {
    fn from(error: TpmServiceError<E>) -> Self {
        match error {
            TpmServiceError::Engine(err) => Self::Engine(err.into()),
            TpmServiceError::Protocol(err) => Self::Protocol(err),
        }
    }
}

/// The server end of one Linux TPM 2.0 proxy device.
#[derive(Debug)]
pub struct VtpmProxy(OwnedFd);

impl From<VtpmProxy> for OwnedFd {
    fn from(proxy: VtpmProxy) -> Self {
        proxy.0
    }
}

impl VtpmProxy {
    /// Create a TPM 2.0 device through `/dev/vtpmx` with `CAP_SYS_ADMIN`.
    ///
    /// The kernel reads and updates the five `u32` fields of the Linux
    /// `vtpm_proxy_new_dev` structure and installs a new server descriptor on
    /// success. Linux does not create it close-on-exec. Serialize creation
    /// with any concurrent process launches or use a separate manager.
    ///
    /// # Errors
    /// Return the OS error on open, device creation or descriptor setup failure.
    pub fn create() -> io::Result<(Self, VtpmDevice)> {
        const NEW_DEV: Opcode = opcode::read_write::<NewDevice>(0xa1, 0);
        const TPM2: u32 = 1;
        let control = File::options().read(true).write(true).open("/dev/vtpmx")?;
        let mut request = NewDevice {
            flags: TPM2,
            fd: u32::MAX,
            ..NewDevice::default()
        };
        unsafe { ioctl(&control, Updater::<NEW_DEV, _>::new(&mut request))? };
        let fd = RawFd::try_from(request.fd).map_err(io::Error::other)?;
        let proxy = Self::from_fd(unsafe { OwnedFd::from_raw_fd(fd) })?;
        let device = VtpmDevice {
            number: request.tpm_num,
            major: request.major,
            minor: request.minor,
        };
        Ok((proxy, device))
    }

    /// Adopt an unused TPM 2.0 server descriptor from a trusted manager.
    /// The descriptor must not refer to `/dev/vtpmx` or the client device.
    ///
    /// # Errors
    /// Return the OS error if setting close-on-exec fails.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        Ok(Self(fd))
    }

    /// Serve one command at a time until `shutdown` is set. Finish a command
    /// already in progress before closing the descriptor. The kernel controls
    /// startup and locality; this adapter does not reset the engine.
    ///
    /// # Errors
    /// Return an error on a failed registration, I/O failure, short write,
    /// engine failure or malformed engine reply. Never retry a partial write.
    pub fn run<E: TpmEngine>(
        self,
        engine: &mut E,
        shutdown: &AtomicBool,
    ) -> Result<(), VtpmProxyError>
    where
        E::Error: Into<Box<dyn Error + Send + Sync>>,
    {
        let mut service = TpmService::new();
        let mut buffers = Zeroizing::new(std::vec![0; 2 * TPM_MAX_COMMAND_SIZE]);
        let (command, response) = buffers.split_at_mut(TPM_MAX_COMMAND_SIZE);
        let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
        while super::wait(&mut fds, shutdown)? {
            let len = retry_on_intr(|| read(&self.0, &mut *command)).map_err(io::Error::from)?;
            if len == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            let frame = &mut command[..len];
            let status;
            let reply = if let Some(rc) = Self::set_locality(&mut service, frame) {
                status = TpmResponse::status_frame(rc);
                &status[..]
            } else {
                service.dispatch(engine, frame, response)?
            };
            frame.zeroize();
            let written = retry_on_intr(|| write(&self.0, reply)).map_err(io::Error::from)?;
            if written != reply.len() {
                return Err(
                    io::Error::new(io::ErrorKind::WriteZero, "short vTPM proxy reply").into(),
                );
            }
            response[..written].zeroize();
        }
        Ok(())
    }

    fn set_locality(service: &mut TpmService, frame: &[u8]) -> Option<TpmRc> {
        const SET_LOCALITY: u32 = 0x2000_1000;
        if frame.get(6..10)? != SET_LOCALITY.to_be_bytes() {
            return None;
        }
        if frame.len() != 11 || frame[2..6] != 11u32.to_be_bytes() {
            return Some(TpmRc::Fmt0(TpmRcBase::CommandSize));
        }
        if frame[..2] != TpmSt::Sessions.value().to_be_bytes() {
            return Some(TpmRc::Fmt0(TpmRcBase::BadTag));
        }
        Some(match TpmLocality::try_from(frame[10]) {
            Ok(locality) => {
                service.set_locality(locality);
                TpmRc::Fmt0(TpmRcBase::Success)
            }
            Err(rc) => rc,
        })
    }
}
