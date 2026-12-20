// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TEARDOWN, emulator::PersistentEmulator};
use anyhow::{Context, Result};
use std::{
    io::{self, Write},
    path::Path,
};
use tpm2_service::{qemu::Qemu, vtpm_proxy::VtpmProxy};

pub(crate) fn run(socket: Option<&Path>, emulator: &mut PersistentEmulator) -> Result<()> {
    if let Some(socket) = socket {
        return Qemu::serve(socket, emulator, &TEARDOWN)
            .with_context(|| format!("cannot serve QEMU on {}", socket.display()));
    }
    let (proxy, device) = VtpmProxy::create().context("cannot create TPM via /dev/vtpmx")?;
    writeln!(io::stdout().lock(), "/dev/tpm{}", device.number)?;
    proxy
        .run(emulator, &TEARDOWN)
        .context("serving Linux vTPM proxy")
}
