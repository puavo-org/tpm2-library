// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Connect a software TPM directly to a [`TpmDevice`](tpm2_device::TpmDevice).
//!
//! [`InProcess`] runs a [`TpmEngine`] behind a [`TpmTransport`] on the calling
//! thread, without a socket or a [`TpmReset`](crate::TpmReset) implementation.
//!
//! ```
//! use std::error::Error;
//! use tpm2_device::TpmDevice;
//! use tpm2_service::{TpmEngine, in_process::InProcess};
//!
//! fn device<E: TpmEngine + 'static>(engine: E) -> TpmDevice
//! where
//!     E::Error: Into<Box<dyn Error + Send + Sync>>,
//! {
//!     TpmDevice::new(Box::new(InProcess::new(engine)))
//! }
//! ```
//!
//! When using [`InProcess`] as a transport directly, pair each successful
//! `send` with one `recv`. TPM rejections arrive as replies. An engine failure
//! fails `send` with `TpmDeviceError::Io` and an invalid reply with
//! `TpmDeviceError::Unmarshal`, and neither leaves a pending reply.

extern crate std;

use crate::{TpmEngine, TpmService, TpmServiceError};
use core::mem;
use std::{boxed::Box, error::Error, io, vec::Vec};
use tpm2_device::{TpmDeviceError, TpmTransport};
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use zeroize::{Zeroize, Zeroizing};

/// A synchronous transport with room for one unread TPM reply.
pub struct InProcess<E> {
    engine: E,
    reply: Zeroizing<Vec<u8>>,
}

impl<E> InProcess<E> {
    /// Accept commands at locality zero without resetting the engine.
    #[must_use]
    pub fn new(engine: E) -> Self {
        Self {
            engine,
            reply: Zeroizing::default(),
        }
    }

    /// Return the engine and discard any unread reply.
    pub fn into_inner(self) -> E {
        self.engine
    }
}

impl<E: TpmEngine> TpmTransport for InProcess<E>
where
    E::Error: Into<Box<dyn Error + Send + Sync>>,
{
    fn send(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError> {
        if !self.reply.is_empty() {
            return Err(io::Error::other("unread TPM reply").into());
        }
        // Publish only a validated reply, even if the engine unwinds.
        let mut reply = mem::take(&mut self.reply);
        reply.resize(TPM_MAX_COMMAND_SIZE, 0);
        let buffer = reply
            .first_chunk_mut()
            .expect("reply resized to command size");
        let len = TpmService::new()
            .dispatch_zeroed(&mut self.engine, frame, buffer)
            .map_err(|error| match error {
                TpmServiceError::Engine(err) => TpmDeviceError::Io(io::Error::other(err)),
                TpmServiceError::Protocol(err) => TpmDeviceError::Unmarshal(err),
            })?;
        reply.truncate(len);
        self.reply = reply;
        Ok(())
    }

    fn recv(&mut self, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError> {
        if self.reply.is_empty() {
            return Err(io::Error::other("no pending TPM reply").into());
        }
        buf.zeroize();
        mem::swap(buf, &mut self.reply);
        self.reply.clear();
        Ok(())
    }
}
