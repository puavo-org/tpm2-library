// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::TEARDOWN;
use std::{fs, io, os::unix::fs::OpenOptionsExt, path::Path, sync::atomic::Ordering};
use tpm2_device::{TpmDeviceError, TpmPosixDevice};

pub(crate) fn open_transport(path: &Path) -> Result<TpmPosixDevice, TpmDeviceError> {
    TpmPosixDevice::builder()
        .with_path(path)
        .with_interrupted(|| TEARDOWN.load(Ordering::Relaxed))
        .build()
}

pub(crate) fn create_private(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
