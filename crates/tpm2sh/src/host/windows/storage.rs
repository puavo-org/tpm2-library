// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use std::{
    ffi::{OsStr, c_void},
    fs::File,
    io::{self, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{self, Component, Path, Prefix},
    ptr::{null, null_mut},
    slice,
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
            ERROR_SUCCESS, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
            RtlNtStatusToDosError, UNICODE_STRING,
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
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ALL_ACCESS,
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_MODE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_TRAVERSE, GetFileInformationByHandle, READ_CONTROL, SYNCHRONIZE,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            SystemServices::ACCESS_ALLOWED_ACE_TYPE,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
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

pub(super) struct PrivateDescriptor(LocalAllocation);

impl PrivateDescriptor {
    pub(super) fn new() -> Result<Self> {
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
        let user_bytes = u32::try_from(size_of::<User>()).expect("fixed Win32 ABI size");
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

    pub(super) fn as_ptr(&self) -> *mut c_void {
        self.0.0
    }

    pub(super) fn verify(&self, handle: &impl AsRawHandle) -> Result<()> {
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

pub(crate) struct StateDirectory {
    directory: File,
    _lock: File,
    security: PrivateDescriptor,
}

impl StateDirectory {
    const LOCK: &str = ".tpm.state.lock";
    const STATE: &str = "tpm.state";
    const TEMP: &str = ".tpm.state.tmp";

    pub(crate) fn open(path: &Path) -> Result<Self> {
        let security = PrivateDescriptor::new()?;
        let path = path::absolute(path)?;
        let mut components = path.components().peekable();
        let Some(Component::Prefix(prefix)) = components.next() else {
            anyhow::bail!("--state must name a directory below a Windows drive root");
        };
        ensure!(
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
                && components.next() == Some(Component::RootDir)
                && components.peek().is_some(),
            "--state must name a directory below a Windows drive root"
        );
        let mut root = prefix.as_os_str().to_os_string();
        root.push("\\");
        let mut directory = File::options()
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root)?;
        ensure!(
            directory.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "--state drive root is a reparse point"
        );
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                anyhow::bail!("invalid component in --state path");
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
        super::io::check_private_volume(&directory)?;
        security
            .verify(&directory)
            .context("checking --state directory permissions")?;
        let lock = open_relative(
            &directory,
            Self::LOCK.as_ref(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            Some(&security),
        )
        .context("cannot lock --state directory")?;
        check_file(&lock, &security).context("checking --state lock file")?;
        Ok(Self {
            directory,
            _lock: lock,
            security,
        })
    }

    pub(crate) fn open_state(&self, provisioning: bool) -> Result<Option<File>> {
        let file = match open_relative(
            &self.directory,
            Self::STATE.as_ref(),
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
        ensure!(!provisioning, "cannot provision an existing TPM state");
        check_file(&file, &self.security).context("checking TPM state file")?;
        Ok(Some(file))
    }

    pub(crate) fn replace_state(&self, bytes: &[u8]) -> Result<()> {
        #[repr(C)]
        struct Rename {
            replace: FILE_RENAME_INFORMATION_0,
            root_directory: std::os::windows::io::RawHandle,
            name_bytes: u32,
            name: [u16; StateDirectory::STATE.len()],
        }
        let mut file = open_relative(
            &self.directory,
            Self::TEMP.as_ref(),
            FILE_GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES | DELETE,
            0,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            Some(&self.security),
        )
        .context("opening temporary TPM state")?;
        check_file(&file, &self.security).context("checking temporary TPM state")?;
        file.set_len(0)?;
        file.write_all(bytes)?;
        file.sync_all()?;

        let name_bytes =
            u32::try_from(Self::STATE.len() * size_of::<u16>()).expect("fixed TPM state name size");
        let rename_bytes = u32::try_from(size_of::<Rename>()).expect("fixed Win32 ABI size");
        let mut rename = Rename {
            replace: FILE_RENAME_INFORMATION_0 {
                Flags: FILE_RENAME_REPLACE_IF_EXISTS,
            },
            root_directory: self.directory.as_raw_handle(),
            name_bytes,
            name: [0; Self::STATE.len()],
        };
        for (out, unit) in rename.name.iter_mut().zip(Self::STATE.encode_utf16()) {
            *out = unit;
        }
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
        .context("replacing TPM state")
    }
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
    let mut name: Vec<_> = name.encode_wide().collect();
    let forbidden = [0, u16::from(b'/'), u16::from(b':'), u16::from(b'\\')];
    if name.is_empty() || name.iter().any(|unit| forbidden.contains(unit)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid state path component",
        ));
    }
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
