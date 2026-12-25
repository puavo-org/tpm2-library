// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use anyhow::anyhow;
use tpm2_device::TpmDeviceError;
use tpm2_protocol::data::TpmRcBase;

/// Maps a [`TpmDeviceError`] to a user-facing error.
///
/// Known TPM return codes are translated into concise diagnostics; every other
/// device error is wrapped with its source chain intact. Apply this at TPM call
/// sites instead of relying on `?`, whose blanket conversion would discard the
/// translation.
#[must_use]
pub fn device_err(err: TpmDeviceError) -> anyhow::Error {
    let rc = match err {
        TpmDeviceError::TpmRc(rc) => rc,
        other => return anyhow::Error::new(other).context("device"),
    };
    match rc.base() {
        TpmRcBase::Handle | TpmRcBase::ReferenceH0 => anyhow!("invalid handle"),
        TpmRcBase::Type => anyhow!("object type not valid for this command"),
        TpmRcBase::AuthFail => anyhow!("access denied"),
        TpmRcBase::AuthMissing => anyhow!("authentication missing"),
        TpmRcBase::Lockout => anyhow!("dictionary attack lockout is active"),
        TpmRcBase::PolicyFail => anyhow!("policy denied"),
        _ => anyhow!("device: {rc} (0x{:08x})", rc.value()),
    }
}
