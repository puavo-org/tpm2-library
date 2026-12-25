// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TEARDOWN, service::PersistentService};
use anyhow::{Context, Result, anyhow};
use std::{fs::File, io, os::windows::io::FromRawHandle, sync::atomic::Ordering};
use tpm2_cli::{PipeStream, PrivateDescriptor, pipe_path};
use tpm2_device::{TpmDeviceError, read_frame_or_eof, write_frame};
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use tpm2_service::{TpmService, TpmServiceError};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_DATA, INVALID_HANDLE_VALUE},
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    },
    System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    },
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) struct NamedPipe(PipeStream);

impl NamedPipe {
    pub(crate) fn listen(name: &str) -> Result<Self> {
        let path = pipe_path(name).map_err(anyhow::Error::msg)?;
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
                Err(err) if PipeStream::is_cancelled(&err) => break,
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
                Err(TpmDeviceError::Io(err)) if PipeStream::is_cancelled(&err) => break,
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
                Err(TpmDeviceError::Io(err)) if PipeStream::is_cancelled(&err) => break,
                Err(TpmDeviceError::Io(err)) if PipeStream::is_disconnected(&err) => {
                    log::warn!("named pipe client left before receiving TPM reply: {err}");
                    break;
                }
                Err(err) => return Err(err).context("writing named pipe TPM reply"),
            }
        }
        Ok(())
    }
}

fn stopping() -> bool {
    TEARDOWN.load(Ordering::Relaxed)
}
