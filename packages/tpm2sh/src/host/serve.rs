// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::TEARDOWN;
#[cfg(windows)]
use crate::host::pipe::NamedPipe;
use crate::service::PersistentService;
use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use std::io::{self, Write};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use tpm2_service::qemu::{Qemu, QemuListener};
#[cfg(target_os = "linux")]
use tpm2_service::vtpm_proxy::{VtpmDevice, VtpmProxy};

pub(crate) enum Endpoint {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Qemu(QemuListener),
    #[cfg(target_os = "linux")]
    VtpmProxy(VtpmProxy, VtpmDevice),
    #[cfg(windows)]
    Pipe(NamedPipe),
}

impl Endpoint {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn qemu(socket: &Path) -> Result<Self> {
        let listener = Qemu::listen(socket)
            .with_context(|| format!("cannot listen on {}", socket.display()))?;
        Ok(Self::Qemu(listener))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn vtpm_proxy() -> Result<Self> {
        let (proxy, device) = VtpmProxy::create().context("cannot create TPM via /dev/vtpmx")?;
        Ok(Self::VtpmProxy(proxy, device))
    }

    #[cfg(windows)]
    pub(crate) fn pipe(name: &str) -> Result<Self> {
        NamedPipe::listen(name).map(Self::Pipe)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn announce(&self) -> Result<()> {
        if let Self::VtpmProxy(_, device) = self {
            let mut out = io::stdout().lock();
            writeln!(out, "/dev/tpm{}", device.number)?;
            out.flush()?;
        }
        Ok(())
    }

    pub(crate) fn run(self, service: &mut PersistentService) -> Result<()> {
        match self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Qemu(listener) => listener
                .serve(service, TEARDOWN.as_atomic())
                .context("serving QEMU"),
            #[cfg(target_os = "linux")]
            Self::VtpmProxy(proxy, _) => proxy
                .run(service, TEARDOWN.as_atomic())
                .context("serving Linux vTPM proxy"),
            #[cfg(windows)]
            Self::Pipe(pipe) => pipe.serve(service).context("serving Windows named pipe"),
        }
    }
}
