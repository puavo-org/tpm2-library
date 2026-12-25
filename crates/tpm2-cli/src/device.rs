// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::str::FromStr;
use tpm2_device::TpmDevice;

#[cfg(unix)]
use std::{path::PathBuf, sync::atomic::Ordering};

/// A TPM target selected on the command line.
///
/// On Unix this is an optional character device path. On Windows it is an
/// optional local named pipe; an unset value selects TPM Base Services.
#[derive(Debug, Default)]
pub struct Device {
    #[cfg(unix)]
    path: Option<PathBuf>,
    #[cfg(windows)]
    pipe: Option<String>,
}

impl FromStr for Device {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        #[cfg(unix)]
        {
            if value.is_empty() {
                return Err("empty path");
            }
            Ok(Self {
                path: Some(PathBuf::from(value)),
            })
        }
        #[cfg(windows)]
        {
            crate::windows::validate_pipe_name(value)?;
            Ok(Self {
                pipe: Some(value.to_owned()),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = value;
            Err("unsupported platform")
        }
    }
}

impl Device {
    /// Returns `true` when the command line selected a device or pipe.
    #[must_use]
    pub fn specified(&self) -> bool {
        #[cfg(unix)]
        {
            self.path.is_some()
        }
        #[cfg(windows)]
        {
            self.pipe.is_some()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }
}

/// An error opening the TPM target.
#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// No device was selected and the platform has no default.
    #[error("missing TPM device")]
    Missing,
    /// The selected device could not be opened.
    #[error("cannot open TPM device {}", .path.display())]
    Open {
        /// The selected device path.
        path: PathBuf,
        /// The transport error.
        #[source]
        source: tpm2_device::TpmDeviceError,
    },
}

/// An error opening the TPM target.
#[cfg(windows)]
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// The TBS context could not be opened.
    #[error("cannot open TPM Base Services")]
    Tbs(#[source] tpm2_device::TpmDeviceError),
    /// Connecting to the named pipe failed.
    #[error(transparent)]
    Pipe(#[from] anyhow::Error),
}

#[cfg(unix)]
impl Device {
    /// Resolves and opens the selected TPM device.
    ///
    /// An explicit option overrides `env`, which overrides `/dev/tpmrm0` on
    /// Linux.
    ///
    /// # Errors
    /// Returns [`DeviceError::Missing`] when no device is selected on a
    /// platform without a default, or [`DeviceError::Open`] when the device
    /// cannot be opened.
    pub fn open(self, env: &str) -> Result<TpmDevice, DeviceError> {
        let path = self
            .path
            .or_else(|| crate::env_path(env))
            .or_else(|| cfg!(target_os = "linux").then(|| PathBuf::from("/dev/tpmrm0")))
            .ok_or(DeviceError::Missing)?;
        let transport = match tpm2_device::TpmPosixDevice::builder()
            .with_path(&path)
            .with_interrupted(|| crate::TEARDOWN.load(Ordering::Relaxed))
            .build()
        {
            Ok(transport) => transport,
            Err(source) => return Err(DeviceError::Open { path, source }),
        };
        Ok(TpmDevice::new(Box::new(transport)))
    }
}

#[cfg(windows)]
impl Device {
    /// Connects to the selected named pipe, or opens TPM Base Services when
    /// no pipe is selected.
    ///
    /// # Errors
    /// Returns [`DeviceError::Tbs`] when TBS cannot be opened, or
    /// [`DeviceError::Pipe`] when the named pipe connection fails.
    pub fn open(self) -> Result<TpmDevice, DeviceError> {
        let transport: Box<dyn tpm2_device::TpmTransport> = match self.pipe {
            Some(pipe) => Box::new(tpm2_device::TpmStreamTransport::new(
                crate::windows::PipeStream::connect(&pipe)?,
            )),
            None => Box::new(tpm2_device::TpmTbsDevice::open().map_err(DeviceError::Tbs)?),
        };
        Ok(TpmDevice::new(transport))
    }
}
