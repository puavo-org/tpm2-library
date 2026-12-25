// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::command::load::{KERNEL_BLOBAUTH_HEX_SIZE, KERNEL_BLOBAUTH_MAX_SIZE};
use anyhow::{Context, Result, anyhow};
use std::ffi::CString;
use tpm2_tpmkey::TpmKeyFile;
use zeroize::Zeroizing;

const KERNEL_BLOB_MAX_SIZE: usize = 2048;

pub(crate) fn add_trusted_key(
    name: &str,
    tpm_key: TpmKeyFile,
    auth: &[u8],
) -> Result<libc::c_long> {
    let blobauth = Zeroizing::new(kernel_blobauth(auth)?);

    // Strip the optional description for older kernels, but preserve
    // both policy sequences and the original sealed object.
    let der = tpm_key.with_description(None).to_der()?;
    anyhow::ensure!(
        der.len() <= KERNEL_BLOB_MAX_SIZE,
        "kernel TPMKey exceeds {KERNEL_BLOB_MAX_SIZE} bytes"
    );
    let mut payload = Zeroizing::new(format!("load {}", hex::encode(der)));
    if !blobauth.is_empty() {
        payload.push_str(" blobauth=");
        payload.push_str(&blobauth);
    }

    let name = CString::new(name).map_err(|_| anyhow!("invalid input: name contains null byte"))?;
    // SAFETY: Both strings are NUL-terminated and the payload stays live for the syscall.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            c"trusted".as_ptr(),
            name.as_ptr(),
            payload.as_ptr().cast::<libc::c_void>(),
            payload.len(),
            libc::KEY_SPEC_USER_KEYRING,
        )
    };

    if ret < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENODEV) {
            return Err(error).context(
                "kernel trusted-key backend unavailable; check CONFIG_TRUSTED_KEYS and \
                 CONFIG_TRUSTED_KEYS_TPM",
            );
        }
        return Err(error).context("failed to add trusted key to the user keyring");
    }

    Ok(ret)
}

/// Encodes an authorization value as the kernel `blobauth` option.
///
/// The kernel decodes 40 hex digits to 20 bytes, and otherwise copies up to 64
/// bytes of a whitespace-separated option verbatim.
fn kernel_blobauth(auth: &[u8]) -> Result<String> {
    // The TPM removes trailing zeros from an authValue.
    let len = auth
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index + 1);
    let (auth, _) = auth.split_at(len);

    if auth.len() == KERNEL_BLOBAUTH_HEX_SIZE {
        return Ok(hex::encode(auth));
    }

    if auth.len() <= KERNEL_BLOBAUTH_MAX_SIZE
        && auth.len() != 2 * KERNEL_BLOBAUTH_HEX_SIZE
        && auth.iter().all(u8::is_ascii_graphic)
    {
        return Ok(auth.iter().copied().map(char::from).collect());
    }

    Err(anyhow!(
        "password cannot be passed to the kernel: use {KERNEL_BLOBAUTH_HEX_SIZE} bytes, or \
         printable ASCII of at most {KERNEL_BLOBAUTH_MAX_SIZE} characters other than {}",
        2 * KERNEL_BLOBAUTH_HEX_SIZE
    ))
}
