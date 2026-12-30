// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2026 Jarkko Sakkinen

use crate::PrivateDescriptor;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, RawHandle},
    },
    path::{self, Component, Path, Prefix},
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
            FILE_RENAME_INFORMATION_0, FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT,
            FileRenameInformation, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
            NtCreateFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            FILE_READ_ATTRIBUTES, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_TRAVERSE, GetFileInformationByHandle, GetVolumeInformationByHandleW, READ_CONTROL,
            SYNCHRONIZE,
        },
        System::{IO::IO_STATUS_BLOCK, SystemServices::FILE_PERSISTENT_ACLS},
    },
};

/// A Windows state directory with an owner-only DACL and an exclusive lock file.
pub struct PrivateStateDirectory {
    directory: File,
    _lock: File,
    security: PrivateDescriptor,
}

impl PrivateStateDirectory {
    /// Opens or creates a private state directory below a Windows drive root.
    /// The lock file is opened exclusively for the lifetime of the directory handle.
    ///
    /// # Errors
    /// Returns an error if the path contains a reparse point, the volume does not
    /// support ACLs, or the directory or lock file cannot be opened or verified.
    pub fn open(path: &Path, lock_name: &str) -> Result<Self> {
        let security = PrivateDescriptor::new()?;
        let path = path::absolute(path)?;
        let mut components = path.components().peekable();
        let Some(Component::Prefix(prefix)) = components.next() else {
            anyhow::bail!("state path must name a directory below a Windows drive root");
        };
        ensure!(
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
                && components.next() == Some(Component::RootDir)
                && components.peek().is_some(),
            "state path must name a directory below a Windows drive root"
        );
        let mut root = prefix.as_os_str().to_os_string();
        root.push("\\");
        let mut directory = File::options()
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root)?;
        ensure!(
            directory.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "state drive root is a reparse point"
        );
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                anyhow::bail!("invalid component in state path");
            };
            let mut access = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            if components.peek().is_none() {
                access |= FILE_ADD_FILE | READ_CONTROL;
            }
            directory = open_relative(
                &directory,
                name,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN_IF,
                FILE_DIRECTORY_FILE,
                Some(&security),
            )?;
        }
        check_private_volume(&directory)?;
        security
            .verify(&directory)
            .context("checking state directory permissions")?;
        let lock = open_relative(
            &directory,
            lock_name.as_ref(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            Some(&security),
        )
        .context("cannot lock state directory")?;
        check_file(&lock, &security).context("checking state lock file")?;
        Ok(Self {
            directory,
            _lock: lock,
            security,
        })
    }

    /// Opens an owner-only state file for reading, or returns `None` if absent.
    ///
    /// # Errors
    /// Returns an error if the name is not a single path component, the file
    /// cannot be opened, or it is not a private regular file with one link.
    pub fn open_file(&self, name: &str) -> Result<Option<File>> {
        let file = match open_relative(
            &self.directory,
            name.as_ref(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            None,
        ) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        check_file(&file, &self.security).context("checking state file")?;
        Ok(Some(file))
    }

    /// Writes and flushes a private staging file, then renames it over the target.
    /// Both names must be distinct single path components.
    ///
    /// # Errors
    /// Returns an error if either name is invalid or if opening, verifying,
    /// writing, flushing, or renaming the staging file fails.
    pub fn replace_file(&self, name: &str, staging: &str, bytes: &[u8]) -> Result<()> {
        #[repr(C)]
        struct Rename {
            replace: FILE_RENAME_INFORMATION_0,
            root_directory: RawHandle,
            name_bytes: u32,
            name: [u16; 255],
        }
        let name = relative_name(name.as_ref())?;
        let mut rename = Rename {
            replace: FILE_RENAME_INFORMATION_0 {
                Flags: FILE_RENAME_REPLACE_IF_EXISTS,
            },
            root_directory: self.directory.as_raw_handle(),
            name_bytes: u32::try_from(name.len() * size_of::<u16>())?,
            name: [0; 255],
        };
        rename
            .name
            .get_mut(..name.len())
            .context("state file name too long")?
            .copy_from_slice(&name);

        let mut file = open_relative(
            &self.directory,
            staging.as_ref(),
            FILE_GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES | DELETE,
            0,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            Some(&self.security),
        )
        .context("opening temporary state file")?;
        check_file(&file, &self.security).context("checking temporary state file")?;
        file.set_len(0)?;
        file.write_all(bytes)?;
        file.sync_all()?;

        let rename_bytes = u32::try_from(size_of::<Rename>())?;
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: Both handles are live, and the rename record contains the entire name.
        nt_result(unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &raw mut status,
                (&raw const rename).cast(),
                rename_bytes,
                FileRenameInformation,
            )
        })
        .context("replacing state file")
    }
}

fn relative_name(name: &OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<_> = name.encode_wide().collect();
    let forbidden = [0, u16::from(b'/'), u16::from(b':'), u16::from(b'\\')];
    if wide.is_empty()
        || name == "."
        || name == ".."
        || wide.iter().any(|unit| forbidden.contains(unit))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid state path component",
        ));
    }
    Ok(wide)
}

fn open_relative(
    directory: &File,
    name: &OsStr,
    access: u32,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    security: Option<&PrivateDescriptor>,
) -> io::Result<File> {
    let mut name = relative_name(name)?;
    let length = u16::try_from(name.len() * size_of::<u16>()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "state path component too long")
    })?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("fixed Win32 ABI size"),
        RootDirectory: directory.as_raw_handle(),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: security
            .map_or(null(), |security| security.as_ptr().cast_const().cast()),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: The directory, name buffer and optional descriptor outlive the synchronous call.
    nt_result(unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    })?;
    // SAFETY: NtCreateFile returned a new owned handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn nt_result(status: NTSTATUS) -> io::Result<()> {
    if status < 0 {
        // SAFETY: The conversion accepts any NTSTATUS value.
        Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) }.cast_signed(),
        ))
    } else {
        Ok(())
    }
}

fn check_file(file: &File, security: &PrivateDescriptor) -> Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The file handle is live and info is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && info.nNumberOfLinks == 1,
        "expected a regular file with one link"
    );
    security.verify(file)
}

/// Checks that the volume containing `file` supports persistent ACLs.
///
/// # Errors
/// Returns an error if the volume cannot be queried or does not support ACLs.
pub fn check_private_volume(file: &File) -> io::Result<()> {
    let mut flags = 0;
    // SAFETY: The file owns the live handle and only the flags are requested.
    if unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &raw mut flags,
            null_mut(),
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::other("output volume does not support file ACLs"));
    }
    Ok(())
}
