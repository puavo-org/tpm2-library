// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Michel Le Bihan

//! A [`TpmTransport`] for Windows, backed by the TPM Base Services (TBS).

use core::ffi::c_void;
use std::io;

use tpm2_protocol::{TpmError, constant::TPM_MAX_COMMAND_SIZE};
use windows_sys::Win32::{
    Foundation::{
        TBS_E_ACCESS_DENIED, TBS_E_SERVICE_DISABLED, TBS_E_SERVICE_NOT_RUNNING, TBS_E_TPM_NOT_FOUND,
    },
    System::TpmBaseServices::{
        TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, TBS_CONTEXT_PARAMS,
        TBS_CONTEXT_PARAMS2, TBS_SUCCESS, TPM_VERSION_20, Tbsi_Context_Create, Tbsip_Context_Close,
        Tbsip_Submit_Command,
    },
};
use zeroize::{Zeroize, Zeroizing};

use crate::{TpmDeviceError, TpmTransport, transport::frame_size};

/// `includeTpm20` in the bitfield of `TBS_CONTEXT_PARAMS2`, which follows
/// `requestRaw` and `includeTpm12`.
const TBS_CONTEXT_INCLUDE_TPM20: u32 = 1 << 2;

/// Maps a TBS result code to a [`TpmDeviceError`].
///
/// A missing TPM, or a TBS service that is not running, is reported as
/// [`MissingDevice`](TpmDeviceError::MissingDevice).
#[allow(clippy::cast_sign_loss)]
fn tbs_error(function: &str, result: u32) -> TpmDeviceError {
    if result == TBS_E_TPM_NOT_FOUND as u32
        || result == TBS_E_SERVICE_NOT_RUNNING as u32
        || result == TBS_E_SERVICE_DISABLED as u32
    {
        return TpmDeviceError::MissingDevice;
    }
    let kind = if result == TBS_E_ACCESS_DENIED as u32 {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    };
    TpmDeviceError::Io(io::Error::new(
        kind,
        format!("{function} failed: 0x{result:08x}"),
    ))
}

/// A [`TpmTransport`] backed by the Windows TPM Base Services.
///
/// TBS is the Windows equivalent of the Linux in-kernel resource manager
/// behind `/dev/tpmrm0`: it virtualizes transient handles and sessions per
/// context, so several programs can share the TPM.
///
/// TBS submits a command and returns its response in a single call. The
/// response is therefore produced by [`send`](TpmTransport::send) and handed
/// over by the following [`recv`](TpmTransport::recv).
pub struct TpmTbsDevice {
    context: *mut c_void,
    response: Zeroizing<Vec<u8>>,
}

impl TpmTbsDevice {
    /// Opens a TBS context for a TPM 2.0 device.
    ///
    /// # Errors
    ///
    /// Returns [`MissingDevice`](crate::TpmDeviceError::MissingDevice) when
    /// the system has no TPM 2.0, or the TBS service is not running.
    /// Returns [`Io`](crate::TpmDeviceError::Io) when creating the context
    /// fails for any other reason.
    pub fn open() -> Result<Self, TpmDeviceError> {
        let mut params = TBS_CONTEXT_PARAMS2 {
            version: TPM_VERSION_20,
            ..Default::default()
        };
        params.Anonymous.asUINT32 = TBS_CONTEXT_INCLUDE_TPM20;

        let mut context: *mut c_void = core::ptr::null_mut();

        // SAFETY: `params` is a valid TBS_CONTEXT_PARAMS2, which TBS accepts in
        // place of TBS_CONTEXT_PARAMS when `version` is TPM_VERSION_20, and
        // `context` is a valid location for the returned handle.
        let result = unsafe {
            Tbsi_Context_Create(
                (&raw const params).cast::<TBS_CONTEXT_PARAMS>(),
                &raw mut context,
            )
        };
        if result != TBS_SUCCESS {
            return Err(tbs_error("Tbsi_Context_Create", result));
        }

        Ok(Self {
            context,
            response: Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)),
        })
    }
}

impl TpmTransport for TpmTbsDevice {
    fn send(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError> {
        self.response.as_mut_slice().zeroize();
        self.response.clear();

        let command_len = u32::try_from(frame.len()).map_err(|_| {
            TpmDeviceError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "command does not fit in a TBS submission",
            ))
        })?;

        self.response.resize(TPM_MAX_COMMAND_SIZE, 0);

        #[allow(clippy::cast_possible_truncation)]
        let mut response_len = TPM_MAX_COMMAND_SIZE as u32;

        // SAFETY: `self.context` was returned by Tbsi_Context_Create and is
        // closed only on drop. The command and response pointers are valid for
        // the lengths passed alongside them.
        let result = unsafe {
            Tbsip_Submit_Command(
                self.context,
                TBS_COMMAND_LOCALITY_ZERO,
                TBS_COMMAND_PRIORITY_NORMAL,
                frame.as_ptr(),
                command_len,
                self.response.as_mut_ptr(),
                &raw mut response_len,
            )
        };
        if result != TBS_SUCCESS {
            self.response.zeroize();
            return Err(tbs_error("Tbsip_Submit_Command", result));
        }

        self.response.truncate(response_len as usize);
        Ok(())
    }

    fn recv(&mut self, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError> {
        buf.as_mut_slice().zeroize();
        buf.clear();
        let size = frame_size(&self.response).inspect_err(|_| self.response.zeroize())?;
        let actual = self.response.len();
        if actual < size {
            self.response.zeroize();
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if actual > size {
            self.response.zeroize();
            return Err(TpmDeviceError::Unmarshal(TpmError::TrailingData {
                offset: size,
                actual: actual - size,
            }));
        }
        std::mem::swap(buf, &mut self.response);
        Ok(())
    }
}

impl Drop for TpmTbsDevice {
    fn drop(&mut self) {
        // SAFETY: `self.context` was returned by Tbsi_Context_Create and has
        // not been closed. A failure here cannot be acted on, so it is ignored.
        unsafe {
            Tbsip_Context_Close(self.context);
        }
    }
}
