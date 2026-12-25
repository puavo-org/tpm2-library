// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmCc, TpmRc, TpmRcBase},
    frame::TpmResponse,
};
use zeroize::Zeroize;

/// The engine's result before wire validation.
#[derive(Clone, Copy, Debug)]
pub enum TpmOutcome {
    /// Number of bytes written to the response slice, including the header.
    Written(usize),
    /// Discard any partial output and send this TPM error instead.
    Rejected(TpmRc),
}

pub(crate) fn write_status(buffer: &mut [u8; TPM_MAX_COMMAND_SIZE], rc: TpmRc) -> usize {
    let frame = TpmResponse::status_frame(rc);
    buffer[..frame.len()].copy_from_slice(&frame);
    frame.len()
}

impl TpmOutcome {
    pub(crate) fn finish(
        self,
        buffer: &mut [u8; TPM_MAX_COMMAND_SIZE],
        cc: TpmCc,
    ) -> Result<usize, TpmError> {
        let len = match self {
            Self::Written(len) => len,
            Self::Rejected(rc) => {
                let value = rc.checked_value().map_err(|err| err.rebase(6))?;
                if rc.base() == TpmRcBase::Success {
                    return Err(TpmError::InvalidRc {
                        offset: 6,
                        value: u64::from(value),
                    });
                }
                write_status(buffer, rc)
            }
        };
        let (bytes, unused) = buffer
            .split_at_mut_checked(len)
            .ok_or(TpmError::BufferOverflow {
                offset: 0,
                needed: len,
                available: TPM_MAX_COMMAND_SIZE,
            })?;
        // An engine may use the rest of the response as scratch space.
        unused.zeroize();
        TpmResponse::cast(bytes)?.validate(cc)?;
        Ok(len)
    }
}
