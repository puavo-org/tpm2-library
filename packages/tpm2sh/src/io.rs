// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::host::io::create_private;
use anyhow::{Context, Result, bail, ensure};

use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

use tpm2_protocol::{TpmError, TpmMarshal, TpmSized, TpmWriter, constant::TPM_MAX_COMMAND_SIZE};
use tpm2_tpmkey::{MAX_KEY_FILE_SIZE, TpmKeyFile};
use zeroize::{Zeroize, Zeroizing};

// PEM and DER containers can include descriptions and multiple policy paths.
pub(crate) const MAX_KEY_INPUT: usize = MAX_KEY_FILE_SIZE;

pub(crate) fn read_key_input(input: Option<&Path>) -> Result<Zeroizing<Vec<u8>>> {
    read_file_input(input, MAX_KEY_INPUT)
}

/// Read files verbatim. Allow a final CRLF on stdin even at the payload limit.
pub(crate) fn read_file_input(input: Option<&Path>, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if input.is_some() {
        return read_binary(input, limit);
    }

    let stdin_limit = limit.checked_add(2).context("input limit too large")?;
    let mut bytes = read_binary(None, stdin_limit)?;
    trim_stdin_text(&mut bytes);
    ensure!(bytes.len() <= limit, "input exceeds {limit} bytes");
    Ok(bytes)
}

pub(crate) fn trim_stdin_text(bytes: &mut Vec<u8>) {
    if let Ok(text) = str::from_utf8(bytes) {
        let trimmed = text.trim_start();
        let start = text.len() - trimmed.len();
        let len = trimmed.trim_end().len();
        if start != 0 {
            bytes.copy_within(start..start + len, 0);
        }
        bytes[len..].zeroize();
        bytes.truncate(len);
    }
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
    let capacity = limit.checked_add(2).context("input limit too large")?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(capacity)
        .context("allocating input buffer")?;
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds {limit} bytes");
    ensure!(!bytes.is_empty(), "unexpected eof");
    Ok(bytes)
}

pub(crate) fn read_public_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let size = usize::try_from(file.metadata()?.len().min(limit as u64))?;
    let capacity = size.checked_add(2).context("input limit too large")?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty(), "{} is empty", path.display());
    ensure!(
        bytes.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(bytes)
}

fn stage_private(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> Result<tempfile::TempPath> {
    let dir = path.parent().context("missing output directory")?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    tempfile::Builder::new()
        .make_in(dir, create_private)
        .and_then(|temp| {
            let (file, staged) = temp.into_parts();
            // Close the exclusive Windows handle before TempPath unlinks on error.
            let mut file = file;
            #[cfg(windows)]
            tpm2_cli::check_private_volume(&file)?;
            write(&mut file)?;
            Ok(staged)
        })
        .with_context(|| format!("staging output for {}", path.display()))
}

/// Stage a new private file beside its destination.
pub(crate) fn stage_binary(path: &Path, parts: &[&[u8]]) -> Result<tempfile::TempPath> {
    stage_private(path, |file| {
        for part in parts {
            file.write_all(part)?;
        }
        Ok(())
    })
}

/// Reject an existing destination, including a dangling symlink.
pub(crate) fn check_new_file(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => bail!("{} already exists", path.display()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("checking {}", path.display())),
    }
}

pub(crate) fn write_new(path: &Path, parts: &[&[u8]]) -> Result<()> {
    stage_binary(path, parts)?
        .persist_noclobber(path)
        .map_err(|err| err.error)
        .with_context(|| format!("writing {}", path.display()))?;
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

pub(crate) fn write_hex_line(writer: &mut dyn Write, data: &[u8]) -> Result<()> {
    write_hex(writer, data)?;
    Ok(writeln!(writer)?)
}

pub(crate) fn write_secret(
    writer: &mut dyn Write,
    output: Option<&Path>,
    data: &[u8],
) -> Result<()> {
    if let Some(path) = output {
        write_new(path, &[data])
    } else {
        write_hex_line(writer, data)
    }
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
    KeyOutput::Replace.write(writer, output, encode_key(tpm_key)?.as_bytes())
}

pub(crate) fn encode_key(tpm_key: &TpmKeyFile) -> Result<Zeroizing<String>> {
    let pem = Zeroizing::new(tpm_key.to_pem()?);
    ensure!(
        pem.len() <= MAX_KEY_INPUT,
        "TPMKey exceeds {MAX_KEY_INPUT} bytes"
    );
    Ok(pem)
}

pub(crate) enum KeyOutput {
    Replace,
    NoClobber,
}

impl KeyOutput {
    pub(crate) fn write(
        self,
        writer: &mut dyn Write,
        output: Option<&Path>,
        data: &[u8],
    ) -> Result<()> {
        let Some(path) = output else {
            return write_binary(writer, None, data);
        };
        if matches!(self, Self::Replace) {
            match path.symlink_metadata() {
                Ok(meta) => ensure!(meta.is_file(), "key output must be a regular file"),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        let staged = stage_private(path, |file| {
            file.write_all(data)?;
            file.sync_all()
        })?;
        match self {
            Self::Replace => staged.persist(path),
            Self::NoClobber => staged.persist_noclobber(path),
        }
        .map_err(|err| err.error)
        .with_context(|| format!("writing key to {}", path.display()))
    }
}

/// Marshals a TPM value into a new zeroizing byte vector.
///
/// # Errors
///
/// Returns a `TpmError` if the object cannot be serialized into the buffer.
pub fn write_object<T: TpmMarshal + TpmSized>(obj: &T) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let mut buf = Zeroizing::new(vec![0; obj.len().min(TPM_MAX_COMMAND_SIZE)]);
    let len = {
        let mut writer = TpmWriter::new(&mut buf);
        obj.marshal(&mut writer)?;
        writer.len()
    };
    if len < buf.len() {
        buf[len..].zeroize();
        buf.truncate(len);
    }
    Ok(buf)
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
