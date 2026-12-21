// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TEARDOWN, service::PersistentService};
use anyhow::{Context, Result};
use std::{
    io::{self, Write},
    path::Path,
};
use tpm2_service::{
    qemu::{Qemu, QemuListener},
    vtpm_proxy::VtpmProxy,
};

/// A host interface that is ready to accept TPM commands.
pub(crate) enum Endpoint {
    Qemu(QemuListener),
    VtpmProxy(VtpmProxy),
}

impl Endpoint {
    /// Listen on a QEMU socket or create a vTPM proxy device and print its path.
    pub(crate) fn open(socket: Option<&Path>) -> Result<Self> {
        if let Some(socket) = socket {
            let listener = Qemu::listen(socket)
                .with_context(|| format!("cannot listen on {}", socket.display()))?;
            return Ok(Self::Qemu(listener));
        }
        let (proxy, device) = VtpmProxy::create().context("cannot create TPM via /dev/vtpmx")?;
        writeln!(io::stdout().lock(), "/dev/tpm{}", device.number)?;
        Ok(Self::VtpmProxy(proxy))
    }

    /// Serve commands until the peer disconnects or teardown is requested.
    pub(crate) fn run(self, service: &mut PersistentService) -> Result<()> {
        match self {
            Self::Qemu(listener) => listener.serve(service, &TEARDOWN).context("serving QEMU"),
            Self::VtpmProxy(proxy) => proxy
                .run(service, &TEARDOWN)
                .context("serving Linux vTPM proxy"),
        }
    }
}
