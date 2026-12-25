// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    TpmError, TpmMarshal, TpmResult, TpmSized, TpmUnmarshal, TpmWriter,
    basic::{TpmHandle, TpmList},
};
use core::fmt::Debug;

mod data;
mod marshal;
mod wire;

pub use self::{data::*, marshal::*, wire::*};
pub use crate::registry::{
    TpmCommandValue, TpmCommandView, TpmResponseOutcome, TpmResponseValue, TpmResponseView,
};

use crate::constant::MAX_SESSIONS;

/// Wire size in bytes of a TPM command or response header.
pub const TPM_HEADER_SIZE: u32 = 10;

/// A fixed-capacity list for command authorization sessions.
pub type TpmAuthCommands = TpmList<crate::data::TpmsAuthCommand, MAX_SESSIONS>;

/// A fixed-capacity list for response authorization sessions.
pub type TpmAuthResponses = TpmList<crate::data::TpmsAuthResponse, MAX_SESSIONS>;

/// A trait for TPM commands and responses that provides static header information.
pub trait TpmHeader {
    /// The Command Code (CC) for the command or response.
    const CC: crate::data::TpmCc;
    /// The number of handles in the handle area.
    const HANDLES: usize;
}

/// A trait for TPM commands and responses that provides dynamic frame information.
pub trait TpmFrame: TpmMarshal + TpmMarshalBody + Debug {
    /// Returns the Command Code (CC) for the command or response.
    fn cc(&self) -> crate::data::TpmCc;
    /// Returns the number of handles in the handle area.
    fn handles(&self) -> usize;
}

/// A trait for marshaling command/response bodies in separate handle and parameter sections.
pub trait TpmMarshalBody: TpmSized {
    /// Marshals the handle area.
    ///
    /// # Errors
    ///
    /// Returns `Err(TpmError)` on a marshal failure.
    fn marshal_handles(&self, writer: &mut TpmWriter) -> TpmResult<()>;

    /// Marshals the parameter area.
    ///
    /// # Errors
    ///
    /// Returns `Err(TpmError)` on a marshal failure.
    fn marshal_parameters(&self, writer: &mut TpmWriter) -> TpmResult<()>;
}

/// Reconstructs an owned command/response body from separate handle and parameter areas.
pub trait TpmUnmarshalBody: TpmHeader + Sized {
    /// Reads the handle area and parameter area into an owned body.
    ///
    /// # Errors
    ///
    /// Returns `Err(TpmError)` when either area is malformed or contains trailing data.
    fn unmarshal_body(handles: &[u8], parameters: &[u8]) -> TpmResult<Self>;
}

/// Reads exactly `N` handles and rejects leftover bytes.
pub(crate) fn unmarshal_handle_area<const N: usize>(start: &[u8]) -> TpmResult<[TpmHandle; N]> {
    let mut handles = [TpmHandle::new(0); N];
    let mut buffer = start;
    for slot in &mut handles {
        let (handle, tail) =
            TpmHandle::unmarshal(buffer).map_err(|e| e.rebase(start.len() - buffer.len()))?;
        *slot = handle;
        buffer = tail;
    }
    ensure_consumed(start, buffer)?;
    Ok(handles)
}

/// Rejects leftover bytes after an exact unmarshal of `start`, where `rest` is
/// the unconsumed tail of `start`.
pub(crate) fn ensure_consumed(start: &[u8], rest: &[u8]) -> TpmResult<()> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(TpmError::TrailingData {
            offset: start.len() - rest.len(),
            actual: rest.len(),
        })
    }
}
