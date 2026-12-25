// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::storage::PrivateDescriptor;
use crate::{TEARDOWN, service::PersistentService};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    sync::atomic::Ordering,
};
use tpm2_device::{
    TpmDeviceError, TpmStreamTransport, TpmTransport, read_frame_or_eof, write_frame,
};
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use tpm2_service::{TpmService, TpmServiceError};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_NOT_FOUND,
        ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
        INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateFileW, FILE_CREATE_PIPE_INSTANCE, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::CreateEventW,
    },
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) struct NamedPipe(PipeStream);

impl NamedPipe {
    pub(crate) fn listen(name: &str) -> Result<Self> {
        let path = pipe_path(name)?;
        let security = PrivateDescriptor::new()?;
        let buffer_size = u32::try_from(TPM_MAX_COMMAND_SIZE)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())?,
            lpSecurityDescriptor: security.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: The pipe path is terminated and the security descriptor is live.
        let handle = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                buffer_size,
                buffer_size,
                0,
                &raw const attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("listening on pipe {name}"));
        }
        // SAFETY: CreateNamedPipeW returned a new owned handle.
        Ok(Self(PipeStream::new(unsafe {
            File::from_raw_handle(handle)
        })?))
    }

    pub(crate) fn connect(name: &str) -> Result<impl TpmTransport + use<>> {
        let path = pipe_path(name)?;
        // SAFETY: The pipe path is terminated and no security attributes are supplied.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_CREATE_PIPE_INSTANCE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("connecting to pipe {name}"));
        }
        // SAFETY: CreateFileW returned a new owned handle.
        let file = unsafe { File::from_raw_handle(handle) };
        PrivateDescriptor::new()?
            .verify(&file)
            .with_context(|| format!("authenticating pipe {name}"))?;
        Ok(TpmStreamTransport::new(PipeStream::new(file)?))
    }

    pub(crate) fn serve(mut self, engine: &mut PersistentService) -> Result<()> {
        let mut service = TpmService::new();
        service
            .reset(engine)
            .map_err(|status| anyhow!("cannot reset TPM: {status:?}"))?;
        let mut command = Zeroizing::new(Vec::new());
        let mut response = Zeroizing::new([0; TPM_MAX_COMMAND_SIZE]);
        while !stopping() {
            match self.0.connect_peer() {
                Ok(()) => self.serve_client(&service, engine, &mut command, &mut response[..])?,
                Err(err) if cancelled(&err) => break,
                Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA.cast_signed()) => (),
                Err(err) => return Err(err).context("accepting named pipe client"),
            }
            self.0
                .disconnect_peer()
                .context("disconnecting named pipe client")?;
        }
        Ok(())
    }

    fn serve_client(
        &mut self,
        service: &TpmService,
        engine: &mut PersistentService,
        command: &mut Vec<u8>,
        response: &mut [u8],
    ) -> Result<()> {
        while !stopping() {
            let frame = match read_frame_or_eof(&mut self.0, command) {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(TpmDeviceError::Io(err)) if cancelled(&err) => break,
                Err(err @ (TpmDeviceError::InvalidFrameSize(_) | TpmDeviceError::Unmarshal(_))) => {
                    log::warn!("invalid named pipe TPM command: {err}");
                    break;
                }
                Err(TpmDeviceError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    log::warn!("truncated named pipe TPM command: {err}");
                    break;
                }
                Err(err) => return Err(err).context("reading named pipe TPM command"),
            };
            if stopping() {
                command.zeroize();
                break;
            }
            let reply = service
                .dispatch(engine, frame, response)
                .map_err(|err| match err {
                    TpmServiceError::Engine(err) => err,
                    TpmServiceError::Protocol(err) => err.into(),
                });
            command.zeroize();
            let reply = reply?;
            let len = reply.len();
            let written = write_frame(&mut self.0, reply);
            response[..len].zeroize();
            match written {
                Ok(()) => (),
                Err(TpmDeviceError::Io(err)) if cancelled(&err) => break,
                Err(TpmDeviceError::Io(err)) if disconnected(&err) => {
                    log::warn!("named pipe client left before receiving TPM reply: {err}");
                    break;
                }
                Err(err) => return Err(err).context("writing named pipe TPM reply"),
            }
        }
        Ok(())
    }
}

fn pipe_path(name: &str) -> Result<Vec<u16>> {
    const PREFIX: &str = r"\\.\pipe\";
    ensure!(
        !matches!(name, "" | "." | "..")
            && name.encode_utf16().count() <= 256 - PREFIX.len()
            && !name
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':')),
        "expected a local, single-component named pipe name"
    );
    Ok(PREFIX
        .encode_utf16()
        .chain(name.encode_utf16())
        .chain([0])
        .collect())
}

fn stopping() -> bool {
    TEARDOWN.load(Ordering::Relaxed)
}

fn cancelled(err: &io::Error) -> bool {
    stopping() && err.kind() == io::ErrorKind::ConnectionAborted
}

fn disconnected(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error().map(i32::cast_unsigned),
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
    )
}

struct PipeStream {
    file: File,
    event: OwnedHandle,
}

impl PipeStream {
    fn new(file: File) -> io::Result<Self> {
        // SAFETY: Null pointers request an unnamed event with default security.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateEventW returned a new owned handle.
        Ok(Self {
            file,
            event: unsafe { OwnedHandle::from_raw_handle(event) },
        })
    }

    fn connect_peer(&mut self) -> io::Result<()> {
        let file = self.file.as_raw_handle();
        // SAFETY: The pipe and OVERLAPPED remain live until the operation completes.
        match self.run_io(|overlapped| unsafe { ConnectNamedPipe(file, overlapped) }) {
            Ok(_) => Ok(()),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_CONNECTED.cast_signed()) => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn disconnect_peer(&mut self) -> io::Result<()> {
        // SAFETY: The pipe handle is live and no operation is pending.
        if unsafe { DisconnectNamedPipe(self.file.as_raw_handle()) } == 0 {
            let err = io::Error::last_os_error();
            if !disconnected(&err) {
                return Err(err);
            }
        }
        Ok(())
    }

    fn run_io(&mut self, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<usize> {
        if stopping() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let file = self.file.as_raw_handle();
        let mut overlapped = OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..OVERLAPPED::default()
        };
        if start(&raw mut overlapped) == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING.cast_signed()) {
                return Err(err);
            }
        }
        let mut bytes = 0;
        loop {
            // SAFETY: The file, event, OVERLAPPED and transfer buffer are still live.
            if unsafe { GetOverlappedResultEx(file, &raw const overlapped, &raw mut bytes, 100, 0) }
                != 0
            {
                return Ok(bytes as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(WAIT_TIMEOUT.cast_signed()) {
                return Err(err);
            }
            if stopping() {
                // SAFETY: Cancel just this operation, keeping all of its storage live.
                let cancel_error = (unsafe { CancelIoEx(file, &raw const overlapped) } == 0)
                    .then(io::Error::last_os_error)
                    .filter(|err| err.raw_os_error() != Some(ERROR_NOT_FOUND.cast_signed()));
                // SAFETY: Cancellation does not complete the request synchronously; drain it
                // before releasing its buffers even if cancellation raced with completion.
                let completion_error = (unsafe {
                    GetOverlappedResult(file, &raw const overlapped, &raw mut bytes, 1)
                } == 0)
                    .then(io::Error::last_os_error);
                if let Some(err) = cancel_error {
                    return Err(err);
                }
                return match completion_error {
                    // Read and write helpers retry Interrupted, including during teardown.
                    Some(err)
                        if err.raw_os_error() == Some(ERROR_OPERATION_ABORTED.cast_signed()) =>
                    {
                        Err(io::ErrorKind::ConnectionAborted.into())
                    }
                    Some(err) => Err(err),
                    None => Ok(bytes as usize),
                };
            }
        }
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = u32::try_from(buf.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let file = self.file.as_raw_handle();
        // SAFETY: The buffer and OVERLAPPED remain live until the operation completes.
        match self.run_io(|overlapped| unsafe {
            ReadFile(file, buf.as_mut_ptr(), len, null_mut(), overlapped)
        }) {
            Err(err) if disconnected(&err) => Ok(0),
            result => result,
        }
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = u32::try_from(buf.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let file = self.file.as_raw_handle();
        // SAFETY: The buffer and OVERLAPPED remain live until the operation completes.
        self.run_io(|overlapped| unsafe {
            WriteFile(file, buf.as_ptr(), len, null_mut(), overlapped)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
