// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! QEMU external TPM control and command channels on Linux and macOS.
//!
//! [`Qemu`] creates a stopped [`TpmService`] and translates QEMU control
//! requests into service operations on a blocking thread.
//!
//! ```no_run
//! use std::path::Path;
//! use std::sync::atomic::AtomicBool;
//! use tpm2_service::qemu::{Qemu, QemuError};
//! use tpm2_service::TpmReset;
//!
//! fn serve_guest<E: TpmReset>(
//!     path: &Path,
//!     engine: &mut E,
//!     stop: &AtomicBool,
//! ) -> Result<(), QemuError>
//! where
//!     E::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
//! {
//!     Qemu::serve(path, engine, stop)
//! }
//! ```
//!
//! Choose an unused path in a private directory. [`Qemu::serve`] creates an
//! owner-only Unix socket, accepts one guest and removes the listening socket.
//! To finish setup before accepting, for example to detach from a terminal,
//! call [`Qemu::listen`] and later [`QemuListener::serve`].
//! For an existing control connection, use [`Qemu::from_stream`] followed by
//! [`Qemu::run`]. QEMU passes a second socket over the control stream for
//! commands and replies.
//!
//! Set `stop` to stop waiting for a guest or the next request. A command in
//! progress runs to completion. A control disconnect or shutdown ends the
//! connection. [`QemuError::Engine`] reports an execution failure and
//! [`QemuError::Service`] a service error, including malformed output.
//!
//! macOS sets close-on-exec immediately after creating, accepting or
//! receiving socket descriptors. Do not fork and exec concurrently with
//! these operations if descriptor inheritance must be excluded.

extern crate std;

use crate::{TpmLocality, TpmReset, TpmService, TpmServiceError};
use core::error::Error;
use rustix::{
    event::{PollFd, PollFlags},
    fs::Mode,
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SocketAddrUnix, SocketType, bind, listen, recvmsg, sockopt::socket_type,
    },
};
#[cfg(target_os = "macos")]
use rustix::{
    fs::chmod,
    io::{FdFlags, fcntl_setfd},
    net::{socket, sockopt::set_socket_nosigpipe},
    process::geteuid,
};
#[cfg(target_os = "linux")]
use rustix::{
    fs::fchmod,
    net::{SocketFlags, socket_with},
};
use std::{
    boxed::Box,
    fs,
    io::{self, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
    vec::Vec,
};
use tpm2_device::{TpmDeviceError, read_frame_or_eof, write_frame};
use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase},
    frame::TpmResponse,
};
use zeroize::{Zeroize, Zeroizing};

/// A failure serving a QEMU connection. TPM errors are sent on the wire instead.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QemuError {
    /// A socket or filesystem operation failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The peer sent an invalid control message or descriptor.
    #[error("{0}")]
    InvalidControl(&'static str),
    /// The control command is not supported.
    #[error("unknown control command {0}")]
    UnknownCommand(u32),
    /// The command channel failed while transferring a frame.
    #[error(transparent)]
    Frame(#[from] TpmDeviceError),
    /// The service could not complete a request.
    #[error(transparent)]
    Service(#[from] TpmError),
    /// The software TPM could not complete a command.
    #[error("TPM engine failed: {0}")]
    Engine(#[source] Box<dyn Error + Send + Sync>),
}

impl From<rustix::io::Errno> for QemuError {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(error.into())
    }
}

impl<E: Into<Box<dyn Error + Send + Sync>>> From<TpmServiceError<E>> for QemuError {
    fn from(error: TpmServiceError<E>) -> Self {
        match error {
            TpmServiceError::Engine(err) => Self::Engine(err.into()),
            TpmServiceError::Protocol(err) => Self::Service(err),
        }
    }
}

type Result<T> = std::result::Result<T, QemuError>;

/// One QEMU TPM control connection.
pub struct Qemu {
    control: UnixStream,
    data: Option<UnixStream>,
}

/// An owner-only Unix socket listening for one QEMU control connection.
///
/// The listener resolves its path at creation and removes it on accept or
/// drop, unless the path no longer refers to the same socket.
pub struct QemuListener {
    listener: UnixListener,
    path: PathBuf,
    socket_id: Option<(u64, u64)>,
}

impl Qemu {
    /// Listen for one guest on an owner-only Unix socket, then [`run`](Self::run).
    ///
    /// Equivalent to [`Qemu::listen`] followed by [`QemuListener::serve`].
    ///
    /// # Errors
    ///
    /// Returns an error from [`Qemu::listen`] or [`QemuListener::serve`].
    pub fn serve<E: TpmReset>(path: &Path, engine: &mut E, shutdown: &AtomicBool) -> Result<()>
    where
        E::Error: Into<Box<dyn Error + Send + Sync>>,
    {
        Self::listen(path)?.serve(engine, shutdown)
    }

    /// Bind an owner-only Unix socket at `path` and start listening.
    ///
    /// Use a private directory with no ACLs granting access to other users and
    /// no ancestors that let other users replace it. macOS requires the parent
    /// to be owned by the effective user with no group or other permission bits.
    /// QEMU can connect as soon as this returns.
    ///
    /// # Errors
    ///
    /// Returns [`QemuError::Io`] if the path does not meet the macOS directory
    /// requirement or if creating, securing, binding or listening on the
    /// socket fails. An existing socket is never overwritten.
    pub fn listen(path: &Path) -> Result<QemuListener> {
        let absolute = std::path::absolute(path)?;
        let mode = Mode::RUSR | Mode::WUSR;
        #[cfg(target_os = "linux")]
        let fd = {
            let fd = socket_with(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                None,
            )?;
            fchmod(&fd, mode)?;
            bind(&fd, &SocketAddrUnix::new(path)?)?;
            fd
        };
        #[cfg(target_os = "macos")]
        let fd = {
            let parent = absolute.parent().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "control socket has no parent")
            })?;
            let dir = fs::metadata(parent)?;
            if !dir.is_dir() || dir.uid() != geteuid().as_raw() || dir.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "control socket requires an owner-only parent directory",
                )
                .into());
            }
            let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
            fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
            bind(&fd, &SocketAddrUnix::new(&absolute)?)?;
            fd
        };
        let socket = fs::symlink_metadata(&absolute)?;
        let listener = QemuListener {
            listener: UnixListener::from(fd),
            path: absolute,
            socket_id: Some((socket.dev(), socket.ino())),
        };
        #[cfg(target_os = "macos")]
        chmod(&listener.path, mode)?;
        listen(&listener.listener, 1)?;
        log::info!("listening on {}", listener.path.display());
        Ok(listener)
    }
}

impl QemuListener {
    /// Accept one guest, remove the socket path, then [`Qemu::run`].
    ///
    /// The peer passes the command socket over the control connection. The
    /// adapter drives a fresh [`TpmService`] for the caller's engine. Return
    /// without serving if `shutdown` is set while waiting for a connection.
    ///
    /// # Errors
    ///
    /// Returns [`QemuError::Io`] on accept or cleanup failure, or an error
    /// from [`Qemu::run`].
    pub fn serve<E: TpmReset>(mut self, engine: &mut E, shutdown: &AtomicBool) -> Result<()>
    where
        E::Error: Into<Box<dyn Error + Send + Sync>>,
    {
        let connection = self.accept(shutdown)?;
        self.unlink()?;
        drop(self);
        if let Some(control) = connection {
            Qemu::from_stream(control)?.run(engine, shutdown)?;
        }
        Ok(())
    }

    fn accept(&self, shutdown: &AtomicBool) -> Result<Option<UnixStream>> {
        let mut fds = [PollFd::new(&self.listener, PollFlags::IN)];
        if super::wait(&mut fds, shutdown)? {
            return Ok(Some(self.listener.accept()?.0));
        }
        Ok(None)
    }

    fn unlink(&mut self) -> Result<()> {
        let Some(socket_id) = self.socket_id else {
            return Ok(());
        };
        let removal = fs::symlink_metadata(&self.path).and_then(|current| {
            if !current.file_type().is_socket() || socket_id != (current.dev(), current.ino()) {
                self.socket_id = None;
                return Err(io::Error::other("control socket was replaced"));
            }
            fs::remove_file(&self.path)
        });
        match removal {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
        self.socket_id = None;
        Ok(())
    }
}

impl Drop for QemuListener {
    fn drop(&mut self) {
        if let Err(err) = self.unlink() {
            log::warn!("cannot remove {}: {err}", self.path.display());
        }
    }
}

#[derive(Debug)]
enum Control {
    GetCapability,
    Init(u32),
    Shutdown,
    GetEstablished,
    SetLocality(u8),
    ResetEstablished(u8),
    Stop,
    SetDataFd(OwnedFd),
    SetBufferSize,
}

impl Control {
    const SET_DATA_FD: u32 = 16;
    fn receive(stream: &mut UnixStream) -> Result<Option<Self>> {
        let mut bytes = [0; 4];
        let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut storage);
        #[cfg(target_os = "linux")]
        let flags = RecvFlags::CMSG_CLOEXEC;
        #[cfg(target_os = "macos")]
        let flags = RecvFlags::empty();
        let msg = recvmsg(
            &*stream,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            flags,
        )?;
        if msg.bytes == 0 {
            return Ok(None);
        }
        if msg.flags.contains(ReturnFlags::CTRUNC) {
            return Err(QemuError::InvalidControl("truncated control message"));
        }
        let mut fd = None;
        for message in control.drain() {
            let RecvAncillaryMessage::ScmRights(rights) = message else {
                return Err(QemuError::InvalidControl("unexpected ancillary message"));
            };
            for received in rights {
                if fd.is_some() {
                    return Err(QemuError::InvalidControl("unexpected data descriptor"));
                }
                #[cfg(target_os = "macos")]
                fcntl_setfd(&received, FdFlags::CLOEXEC)?;
                fd = Some(received);
            }
        }
        stream.read_exact(&mut bytes[msg.bytes..])?;
        let code = u32::from_be_bytes(bytes);
        if code != Self::SET_DATA_FD && fd.is_some() {
            return Err(QemuError::InvalidControl("unexpected data descriptor"));
        }
        let mut argument = || -> std::io::Result<[u8; 4]> {
            let mut word = [0; 4];
            stream.read_exact(&mut word)?;
            Ok(word)
        };
        let command = match code {
            1 => Self::GetCapability,
            2 => Self::Init(u32::from_be_bytes(argument()?)),
            3 => Self::Shutdown,
            4 => Self::GetEstablished,
            5 => Self::SetLocality(argument()?[0]),
            11 => Self::ResetEstablished(argument()?[0]),
            14 => Self::Stop,
            Self::SET_DATA_FD => Self::SetDataFd(
                fd.ok_or(QemuError::InvalidControl("missing QEMU data descriptor"))?,
            ),
            17 => {
                argument()?;
                Self::SetBufferSize
            }
            _ => return Err(QemuError::UnknownCommand(code)),
        };
        Ok(Some(command))
    }
}

impl Qemu {
    const CAPABILITIES: u32 = 0x348f;

    /// Take ownership of a connected, blocking QEMU control stream.
    ///
    /// # Errors
    ///
    /// Returns [`QemuError::Io`] if configuring the stream fails.
    pub fn from_stream(control: UnixStream) -> Result<Self> {
        Self::configure(&control)?;
        Ok(Self {
            control,
            data: None,
        })
    }

    fn configure(stream: &UnixStream) -> Result<()> {
        #[cfg(target_os = "macos")]
        set_socket_nosigpipe(stream, true)?;
        let timeout = Some(Duration::from_secs(2));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        Ok(())
    }

    /// Stop dispatch until QEMU initializes the TPM. Serve requests until
    /// QEMU disconnects, requests shutdown, or `shutdown` is set.
    ///
    /// # Errors
    ///
    /// Returns [`QemuError::InvalidControl`] or [`QemuError::UnknownCommand`]
    /// for protocol violations, [`QemuError::Io`] or [`QemuError::Frame`] for
    /// transport failures, [`QemuError::Service`] for malformed output,
    /// or [`QemuError::Engine`] if execution fails.
    pub fn run<E: TpmReset>(mut self, engine: &mut E, shutdown: &AtomicBool) -> Result<()>
    where
        E::Error: Into<Box<dyn Error + Send + Sync>>,
    {
        let mut service = TpmService::new();
        service.stop();
        let mut response = Zeroizing::new(std::vec![0; TPM_MAX_COMMAND_SIZE]);
        let mut frame = Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE));
        loop {
            let control = PollFd::new(&self.control, PollFlags::IN);
            let fds: &mut [_] = match &self.data {
                Some(data) => &mut [control, PollFd::new(data, PollFlags::IN)],
                None => &mut [control],
            };
            if !super::wait(fds, shutdown)? {
                return Ok(());
            }
            if !fds[0].revents().is_empty() {
                let Some(command) = Control::receive(&mut self.control)? else {
                    return Ok(());
                };
                log::debug!("control: {command:?}");
                let done = matches!(command, Control::Shutdown);
                self.handle(command, &mut service, engine)?;
                if done {
                    return Ok(());
                }
            } else if let Some(data) = &mut self.data {
                match read_frame_or_eof(data, &mut frame) {
                    Ok(Some(command)) => {
                        let reply = service.dispatch(engine, command, &mut response)?;
                        frame.zeroize();
                        let len = reply.len();
                        write_frame(data, reply)?;
                        response[..len].zeroize();
                    }
                    Err(TpmDeviceError::InvalidFrameSize(_)) => {
                        let reply = TpmResponse::status_frame(TpmRc::Fmt0(TpmRcBase::CommandSize));
                        write_frame(data, &reply)?;
                        self.data = None;
                    }
                    Ok(None) => self.data = None,
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }

    fn handle(
        &mut self,
        command: Control,
        service: &mut TpmService,
        engine: &mut impl TpmReset,
    ) -> Result<()> {
        let mut reply = [0; 16];
        let mut size = 4;
        let mut rc = TpmRcBase::Success;
        match command {
            Control::GetCapability => {
                reply[4..8].copy_from_slice(&Self::CAPABILITIES.to_be_bytes());
                size = 8;
            }
            Control::SetDataFd(fd) => {
                if self.data.is_some() {
                    return Err(QemuError::InvalidControl("data channel already connected"));
                }
                if socket_type(&fd)? != SocketType::STREAM {
                    return Err(QemuError::InvalidControl("expected a stream socket"));
                }
                let data = UnixStream::from(fd);
                data.peer_addr()
                    .map_err(|_| QemuError::InvalidControl("expected a connected Unix socket"))?;
                Self::configure(&data)?;
                self.data = Some(data);
            }
            Control::SetBufferSize => {
                let limit = u32::try_from(TPM_MAX_COMMAND_SIZE)
                    .map_err(io::Error::other)?
                    .to_be_bytes();
                reply[4..].as_chunks_mut::<4>().0.fill(limit);
                size = 16;
            }
            Control::Init(flags) => {
                if flags & !1 != 0 {
                    rc = TpmRcBase::Value;
                } else if let Err(error) = service.reset(engine) {
                    rc = error.base();
                }
            }
            Control::GetEstablished => size = 8,
            Control::ResetEstablished(locality) => {
                if !matches!(locality, 3 | 4) {
                    rc = TpmRcBase::Locality;
                }
            }
            Control::SetLocality(locality) => match TpmLocality::try_from(locality) {
                Ok(locality) => service.set_locality(locality),
                Err(error) => rc = error.base(),
            },
            Control::Stop | Control::Shutdown => service.stop(),
        }
        reply[..4].copy_from_slice(&rc.value().to_be_bytes());
        self.control.write_all(&reply[..size])?;
        Ok(())
    }
}
