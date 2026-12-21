// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use alloc::vec::Vec;
use core::mem;
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use zeroize::{Zeroize, Zeroizing};

pub(crate) struct Reply(Zeroizing<Vec<u8>>);

impl Reply {
    pub(crate) fn new() -> Self {
        Self(Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    #[cfg(feature = "dispatcher")]
    pub(crate) fn set_status(&mut self, rc: tpm2_protocol::data::TpmRc) {
        debug_assert!(self.0.is_empty());
        self.0
            .extend_from_slice(&crate::TpmOutcome::status_frame(rc));
    }

    pub(crate) fn buffer(&mut self) -> &mut [u8] {
        self.0.resize(TPM_MAX_COMMAND_SIZE, 0);
        &mut self.0
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        // The engine may have written past the end of the validated reply.
        self.0[len..].zeroize();
        self.0.truncate(len);
    }

    pub(crate) fn clear(&mut self) {
        self.0.as_mut_slice().zeroize();
        self.0.clear();
    }

    pub(crate) fn transfer(&mut self, buf: &mut Vec<u8>) {
        buf.zeroize();
        buf.reserve(TPM_MAX_COMMAND_SIZE);
        mem::swap(buf, &mut self.0);
    }
}
