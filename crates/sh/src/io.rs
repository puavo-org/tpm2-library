// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};

use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

use tpm2_protocol::{TpmError, TpmMarshal, TpmSized, TpmWriter, constant::TPM_MAX_COMMAND_SIZE};
use tpm2_tpmkey::TpmKeyFile;
use zeroize::Zeroizing;

// PEM and DER containers can include descriptions and multiple policy paths.
const MAX_KEY_INPUT: usize = 64 * 1024;

#[cfg(unix)]
pub(crate) fn create_private(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
pub(crate) fn create_private(path: &Path) -> io::Result<fs::File> {
    use std::{
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle},
        },
        ptr::null_mut,
    };
    use windows_sys::{
        Win32::{
            Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
            Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
                },
                SECURITY_ATTRIBUTES,
            },
            Storage::FileSystem::{
                CREATE_NEW, CreateFileW, FILE_READ_ATTRIBUTES, GetVolumeInformationByHandleW,
            },
            System::SystemServices::FILE_PERSISTENT_ACLS,
        },
        core::w,
    };

    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    name.push(0);
    let mut descriptor = null_mut();
    // Protect the DACL from inheritance and grant full control only to the owner.
    // SAFETY: The SDDL string is terminated and the output pointer is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;FA;;;OW)"),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("fixed Win32 ABI size"),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: The name and descriptor stay live through CreateFileW. Capture
    // its error before freeing the descriptor allocated by the converter.
    let file = unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            0,
            &raw const attributes,
            CREATE_NEW,
            0,
            null_mut(),
        );
        let result = if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(fs::File::from_raw_handle(handle))
        };
        LocalFree(descriptor);
        result
    }?;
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
    Ok(file)
}

pub(crate) fn read_key_input(input: Option<&Path>) -> Result<Zeroizing<Vec<u8>>> {
    read_file_input(input, MAX_KEY_INPUT)
}

/// Read files verbatim. Allow a final CRLF on stdin even at the payload limit.
pub(crate) fn read_file_input(input: Option<&Path>, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if input.is_some() {
        return read_binary(input, limit);
    }

    let mut bytes = read_binary(None, limit + 2)?;
    if let Ok(text) = str::from_utf8(&bytes) {
        let trimmed = text.trim_start();
        let start = text.len() - trimmed.len();
        let len = trimmed.trim_end().len();
        if start != 0 {
            bytes.copy_within(start..start + len, 0);
        }
        bytes.truncate(len);
    }
    ensure!(bytes.len() <= limit, "input exceeds {limit} bytes");
    Ok(bytes)
}

pub(crate) fn read_binary(input: Option<&Path>, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    match input {
        Some(path) => {
            let file =
                fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
            read_bounded(file, limit).with_context(|| format!("reading {}", path.display()))
        }
        None => read_bounded(io::stdin().lock(), limit),
    }
}
pub(crate) fn read_bounded(reader: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    // Leave spare capacity even after the overflow probe: read_to_end must
    // never grow the allocation and release an unwiped copy of the input.
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 2));
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds {limit} bytes");
    ensure!(!bytes.is_empty(), "unexpected eof");
    Ok(bytes)
}

pub(crate) fn read_public_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let size = usize::try_from(file.metadata()?.len().min(limit as u64))?;
    let mut bytes = Vec::with_capacity(size + 2);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty(), "{} is empty", path.display());
    ensure!(
        bytes.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(bytes)
}

/// Stage a new private file beside its destination.
pub(crate) fn stage_binary(path: &Path, parts: &[&[u8]]) -> Result<tempfile::TempPath> {
    let dir = path.parent().context("missing output directory")?;
    let mut file = tempfile::Builder::new().make_in(dir, create_private)?;
    for part in parts {
        file.write_all(part)?;
    }
    Ok(file.into_temp_path())
}

pub(crate) fn write_new(path: &Path, parts: &[&[u8]]) -> Result<()> {
    stage_binary(path, parts)?
        .persist_noclobber(path)
        .map_err(|err| err.error)?;
    Ok(())
}

pub(crate) fn write_binary(
    writer: &mut dyn Write,
    output: Option<&Path>,
    data: &[u8],
) -> Result<()> {
    if let Some(path) = output {
        return write_new(path, &[data]);
    }
    writer.write_all(data)?;
    writer.flush()?;
    Ok(())
}

pub(crate) fn write_hex(writer: &mut dyn Write, data: &[u8]) -> Result<()> {
    let mut buffer = Zeroizing::new([0; 1024]);
    for chunk in data.chunks(buffer.len() / 2) {
        let encoded = &mut buffer[..2 * chunk.len()];
        hex::encode_to_slice(chunk, encoded)?;
        writer.write_all(encoded)?;
    }
    Ok(())
}

pub(crate) fn write_secret(
    writer: &mut dyn Write,
    output: Option<&Path>,
    data: &[u8],
) -> Result<()> {
    if output.is_some() {
        write_binary(writer, output, data)?;
    } else {
        write_hex(writer, data)?;
        writeln!(writer)?;
    }
    Ok(())
}

/// Writes the key in PEM format to `output`, or to `writer` if no path is set.
/// Replace regular files atomically, without following symbolic links.
///
/// # Errors
///
/// Returns an error if encoding the key or writing the output fails.
pub fn write_key_data(
    writer: &mut dyn Write,
    tpm_key: &TpmKeyFile,
    output: Option<&Path>,
) -> Result<()> {
    let pem = Zeroizing::new(tpm_key.to_pem()?);
    ensure!(
        pem.len() <= MAX_KEY_INPUT,
        "TPMKey exceeds {MAX_KEY_INPUT} bytes"
    );
    KeyOutput::new(writer, output).write(pem.as_bytes())
}

pub(crate) enum KeyOutput<'a> {
    Stream(&'a mut dyn Write),
    File(&'a Path),
}

impl<'a> KeyOutput<'a> {
    pub(crate) fn new(writer: &'a mut dyn Write, output: Option<&'a Path>) -> Self {
        match output {
            Some(path) => Self::File(path),
            None => Self::Stream(writer),
        }
    }

    pub(crate) fn write(self, data: &[u8]) -> Result<()> {
        let path = match self {
            Self::Stream(writer) => return write_binary(writer, None, data),
            Self::File(path) => path,
        };
        match path.symlink_metadata() {
            Ok(meta) => ensure!(meta.is_file(), "key output must be a regular file"),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file = tempfile::Builder::new().make_in(dir, create_private)?;
        file.write_all(data)?;
        file.as_file().sync_all()?;
        file.into_temp_path()
            .persist(path)
            .map_err(|err| err.error)?;
        Ok(())
    }
}

/// Marshals a TPM value into a new byte vector.
///
/// # Errors
///
/// Returns a `TpmError` if the object cannot be serialized into the buffer.
pub fn write_object<T: TpmMarshal + TpmSized>(obj: &T) -> Result<Vec<u8>, TpmError> {
    let mut buf = Zeroizing::new(vec![0; obj.len().min(TPM_MAX_COMMAND_SIZE)]);
    let len = {
        let mut writer = TpmWriter::new(&mut buf);
        obj.marshal(&mut writer)?;
        writer.len()
    };
    buf.truncate(len);
    Ok(std::mem::take(&mut *buf))
}

/// Parses a decimal or `0x`-prefixed hexadecimal `u32`.
///
/// # Errors
///
/// Returns an error if the string is not a valid number.
pub fn parse_u32(s: &str) -> Result<u32, std::num::ParseIntError> {
    let trimmed = s.trim();
    if let Some(stripped) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(stripped, 16)
    } else {
        trimmed.parse::<u32>()
    }
}
