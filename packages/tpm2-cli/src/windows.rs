// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Private-object security descriptors and named-pipe streams.

use anyhow::{Context, Result, ensure};
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    slice,
    sync::atomic::Ordering,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_NOT_FOUND,
        ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, ERROR_SUCCESS,
        INVALID_HANDLE_VALUE, LocalFree, WAIT_TIMEOUT,
    },
    Globalization::lstrlenW,
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        GetSecurityDescriptorOwner, GetTokenInformation, OWNER_SECURITY_INFORMATION,
        SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_ALL_ACCESS, FILE_CREATE_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING, ReadFile, SECURITY_ANONYMOUS,
        SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
        Pipes::{ConnectNamedPipe, DisconnectNamedPipe},
        SystemServices::ACCESS_ALLOWED_ACE_TYPE,
        Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken},
    },
};

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: This owns a LocalAlloc allocation returned by Windows.
        if !unsafe { LocalFree(self.0) }.is_null() {
            log::error!(
                "cannot free Windows security allocation: {}",
                io::Error::last_os_error()
            );
        }
    }
}

/// An owner-only security descriptor for the current user.
pub struct PrivateDescriptor(LocalAllocation);

impl PrivateDescriptor {
    /// Creates a protected DACL that grants full access only to the current
    /// user.
    ///
    /// # Errors
    /// Returns an error if the current user SID or security descriptor cannot
    /// be created.
    pub fn new() -> Result<Self> {
        #[repr(C)]
        struct User {
            token_user: TOKEN_USER,
            sid: [u8; SECURITY_MAX_SID_SIZE as usize],
        }

        let mut token = null_mut();
        // SAFETY: The current process pseudo-handle is valid and token is writable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error()).context("opening current process token");
        }
        // SAFETY: OpenProcessToken returned a new owned handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut user = User {
            token_user: TOKEN_USER::default(),
            sid: [0; SECURITY_MAX_SID_SIZE as usize],
        };
        let mut size = 0;
        let user_bytes = u32::try_from(size_of::<User>())
            .context("Windows user token buffer exceeds a u32 length")?;
        // SAFETY: The aligned buffer fits TOKEN_USER and the largest possible SID.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                (&raw mut user).cast(),
                user_bytes,
                &raw mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("reading current user SID");
        }

        let mut sid = null_mut();
        // SAFETY: TokenUser returned a valid SID in the live user buffer.
        if unsafe { ConvertSidToStringSidW(user.token_user.User.Sid, &raw mut sid) } == 0 {
            return Err(io::Error::last_os_error()).context("formatting current user SID");
        }
        let _sid = LocalAllocation(sid.cast());
        // SAFETY: The converter returned a NUL-terminated string owned by _sid.
        let length = usize::try_from(unsafe { lstrlenW(sid) }).context("invalid SID length")?;
        // SAFETY: The SID string is still live, and length is its UTF-16 code unit count.
        let sid = unsafe { slice::from_raw_parts(sid, length) };
        let sddl: Vec<_> = "O:"
            .encode_utf16()
            .chain(sid.iter().copied())
            .chain("D:P(A;;FA;;;".encode_utf16())
            .chain(sid.iter().copied())
            .chain(")\0".encode_utf16())
            .collect();
        let mut descriptor = null_mut();
        // SAFETY: The SDDL string is terminated and descriptor is writable.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("creating owner-only DACL");
        }
        Ok(Self(LocalAllocation(descriptor)))
    }

    /// Returns the raw security descriptor pointer.
    #[must_use]
    pub fn as_ptr(&self) -> *mut c_void {
        self.0.0
    }

    /// Verifies that `handle` has current-user ownership and an owner-only
    /// protected DACL.
    ///
    /// # Errors
    /// Returns an error if the handle's security descriptor cannot be read or
    /// does not match the expected owner and DACL.
    pub fn verify(&self, handle: &impl AsRawHandle) -> Result<()> {
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut actual = null_mut();
        // SAFETY: The handle is live and all non-null output pointers are writable.
        let error = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                null_mut(),
                &raw mut dacl,
                null_mut(),
                &raw mut actual,
            )
        };
        if error != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(error.cast_signed()))
                .context("reading owner and DACL");
        }
        let actual = LocalAllocation(actual);
        let mut expected = null_mut();
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: Both descriptors are live and the output pointers are writable.
        if unsafe {
            GetSecurityDescriptorOwner(self.as_ptr(), &raw mut expected, null_mut()) == 0
                || GetSecurityDescriptorControl(actual.0, &raw mut control, &raw mut revision) == 0
        } {
            return Err(io::Error::last_os_error()).context("checking owner and DACL");
        }
        // SAFETY: Non-null owner and DACL pointers refer into the live descriptors.
        ensure!(
            unsafe {
                !owner.is_null()
                    && EqualSid(owner, expected) != 0
                    && !dacl.is_null()
                    && (*dacl).AceCount == 1
                    && control & SE_DACL_PROTECTED != 0
            },
            "expected current user ownership and a protected owner-only DACL"
        );
        let mut ace = null_mut();
        // SAFETY: The DACL contains one ACE and the output pointer is writable.
        if unsafe { GetAce(dacl, 0, &raw mut ace) } == 0 {
            return Err(io::Error::last_os_error()).context("reading access control entry");
        }
        // SAFETY: The DACL's entry has a valid header. Check its type and size before casting.
        ensure!(
            unsafe {
                let header = &*ace.cast::<ACE_HEADER>();
                u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                    && header.AceFlags == 0
                    && usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>()
                    && {
                        let allow = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                        allow.Mask == FILE_ALL_ACCESS
                            && EqualSid(expected, (&raw const allow.SidStart).cast_mut().cast())
                                != 0
                    }
            },
            "expected a single access control entry granting full access to the current user"
        );
        Ok(())
    }
}

/// A blocking view of a Windows named pipe.
pub struct PipeStream {
    file: File,
    event: OwnedHandle,
}

impl PipeStream {
    /// Connects to a local named pipe and verifies its owner-only security
    /// descriptor.
    ///
    /// # Errors
    /// Returns an error if the pipe name is invalid, the connection fails, or
    /// the server does not have the expected security descriptor.
    pub(crate) fn connect(name: &str) -> Result<Self> {
        let path = pipe_path(name).map_err(anyhow::Error::msg)?;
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
        Self::new(file).map_err(Into::into)
    }

    /// Wraps an open pipe handle in an asynchronous event and I/O wrapper.
    ///
    /// # Errors
    /// Returns an error if the event cannot be created.
    pub fn new(file: File) -> io::Result<Self> {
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

    /// Accepts a client on a listening pipe.
    ///
    /// # Errors
    /// Returns an error if the accept operation fails.
    pub fn connect_peer(&mut self) -> io::Result<()> {
        let file = self.file.as_raw_handle();
        // SAFETY: The pipe and OVERLAPPED remain live until the operation completes.
        match self.run_io(|overlapped| unsafe { ConnectNamedPipe(file, overlapped) }) {
            Ok(_) => Ok(()),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_CONNECTED.cast_signed()) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Disconnects the current client from a listening pipe.
    ///
    /// # Errors
    /// Returns an error if disconnecting fails for a reason other than an
    /// already disconnected pipe.
    pub fn disconnect_peer(&mut self) -> io::Result<()> {
        // SAFETY: The pipe handle is live and no operation is pending.
        if unsafe { DisconnectNamedPipe(self.file.as_raw_handle()) } == 0 {
            let err = io::Error::last_os_error();
            if !Self::is_disconnected(&err) {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Returns whether `err` indicates that teardown interrupted the I/O.
    #[must_use]
    pub fn is_cancelled(err: &io::Error) -> bool {
        crate::TEARDOWN.load(Ordering::Relaxed) && err.kind() == io::ErrorKind::ConnectionAborted
    }

    /// Returns whether `err` indicates a disconnected pipe.
    #[must_use]
    pub fn is_disconnected(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error().map(i32::cast_unsigned),
            Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
        )
    }

    fn run_io(&mut self, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<usize> {
        if crate::TEARDOWN.load(Ordering::Relaxed) {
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
            if crate::TEARDOWN.load(Ordering::Relaxed) {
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
            Err(err) if Self::is_disconnected(&err) => Ok(0),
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

pub(crate) fn validate_pipe_name(name: &str) -> Result<(), &'static str> {
    pipe_path(name).map(|_| ())
}

/// Builds the NUL-terminated Win32 path for a local named pipe.
///
/// # Errors
/// Returns an error if `name` is not a single local path component.
pub fn pipe_path(name: &str) -> Result<Vec<u16>, &'static str> {
    const PREFIX: &str = r"\\.\pipe\";
    if matches!(name, "" | "." | "..")
        || name.encode_utf16().count() > 256 - PREFIX.len()
        || name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':'))
    {
        return Err("expected a local, single-component named pipe name");
    }
    Ok(PREFIX
        .encode_utf16()
        .chain(name.encode_utf16())
        .chain([0])
        .collect())
}
