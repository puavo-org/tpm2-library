// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase, TpmSt},
    frame::{TPM_HEADER_SIZE, TpmResponse},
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

impl TpmOutcome {
    pub(crate) fn status_frame(rc: TpmRc) -> [u8; TPM_HEADER_SIZE as usize] {
        let tag = if rc.base() == TpmRcBase::BadTag {
            TpmSt::RspCommand
        } else {
            TpmSt::NoSessions
        };
        let mut frame = [0; TPM_HEADER_SIZE as usize];
        frame[..2].copy_from_slice(&tag.value().to_be_bytes());
        frame[2..6].copy_from_slice(&TPM_HEADER_SIZE.to_be_bytes());
        frame[6..].copy_from_slice(&rc.value().to_be_bytes());
        frame
    }

    pub(crate) fn finish(self, buffer: &mut [u8; TPM_MAX_COMMAND_SIZE]) -> Result<usize, TpmError> {
        let len = match self {
            Self::Written(len) => len,
            Self::Rejected(rc) => {
                if rc.base() == TpmRcBase::Success {
                    return Err(TpmError::InvalidRc {
                        offset: 6,
                        value: 0,
                    });
                }
                let frame = Self::status_frame(rc);
                buffer[..frame.len()].copy_from_slice(&frame);
                frame.len()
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
        if bytes == Self::status_frame(TpmRc::Fmt0(TpmRcBase::BadTag)) {
            return Ok(len);
        }
        let response = TpmResponse::cast(bytes)?;
        let rc = response.rc()?;
        if rc.base() != TpmRcBase::Success {
            let tag = response.tag()?;
            if rc.base() == TpmRcBase::BadTag || tag != TpmSt::NoSessions {
                return Err(TpmError::InvalidTag {
                    offset: 0,
                    value: u64::from(tag.value()),
                });
            }
            if !response.body().is_empty() {
                return Err(TpmError::TrailingData {
                    offset: TPM_HEADER_SIZE as usize,
                    actual: response.body().len(),
                });
            }
        }
        Ok(len)
    }
}
