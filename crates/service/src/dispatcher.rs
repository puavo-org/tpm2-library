// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TpmLocality, TpmOutcome, TpmService, buffer::Reply};
use alloc::vec::Vec;
use core::{error::Error, fmt};
use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase},
    frame::TpmCommand,
};
use zeroize::{Zeroize, Zeroizing};

/// Identifies one command or reset on a single [`TpmDispatcher`] instance.
/// The ID stays the same through all writes of the command's reply.
/// IDs from different instances are not interchangeable and may compare equal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationId(u64);

/// Work for the caller. Polling performs no I/O.
#[must_use]
pub enum Action<'a> {
    /// Accept a command or a host operation.
    Idle,
    /// Execute once and report the result with [`TpmDispatcher::submit_outcome`].
    Execute {
        /// Pass this ID back with the engine outcome.
        id: OperationId,
        /// Locality selected before submission.
        locality: TpmLocality,
        /// Validated command envelope.
        command: &'a TpmCommand,
        /// Bounded storage for the complete wire reply.
        response: &'a mut [u8],
    },
    /// Reset the engine and call [`TpmDispatcher::reset_complete`].
    Reset {
        /// Pass this ID back with the reset result.
        id: OperationId,
    },
    /// Write the remaining bytes and call [`TpmDispatcher::reply_written`].
    WriteReply {
        /// The command that produced this reply.
        id: OperationId,
        /// Unacknowledged bytes of the validated reply.
        bytes: &'a [u8],
    },
}

enum Phase {
    Idle,
    Command(TpmLocality),
    Execute(TpmLocality),
    Reset,
    WriteReply(usize),
}

/// One caller-driven TPM endpoint with room for one outstanding operation.
pub struct TpmDispatcher {
    service: TpmService,
    phase: Phase,
    id: OperationId,
    command: Zeroizing<Vec<u8>>,
    reply: Reply,
}

impl Default for TpmDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl TpmDispatcher {
    /// Allocate command and reply buffers and start at locality zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            service: TpmService::new(),
            phase: Phase::Idle,
            id: OperationId(0),
            command: Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)),
            reply: Reply::new(),
        }
    }

    fn ensure_idle(&self) -> Result<(), TpmDispatcherError> {
        match self.phase {
            Phase::Idle => Ok(()),
            _ => Err(TpmDispatcherError::Busy),
        }
    }

    fn start_operation(&mut self) -> Result<(), TpmDispatcherError> {
        self.ensure_idle()?;
        let Some(next) = self.id.0.checked_add(1) else {
            return Err(TpmDispatcherError::IdExhausted);
        };
        self.id = OperationId(next);
        Ok(())
    }

    fn ensure_current(&self, id: OperationId) -> Result<(), TpmDispatcherError> {
        if id != self.id || matches!(self.phase, Phase::Idle) {
            return Err(TpmDispatcherError::StaleOperation);
        }
        Ok(())
    }

    /// Select the locality for subsequent commands. Reset restores locality zero.
    ///
    /// # Errors
    /// Returns [`TpmDispatcherError::Busy`] during an operation.
    pub fn set_locality(&mut self, locality: TpmLocality) -> Result<(), TpmDispatcherError> {
        self.ensure_idle()?;
        self.service.set_locality(locality);
        Ok(())
    }

    /// Reject commands until a reset succeeds.
    ///
    /// # Errors
    /// Returns [`TpmDispatcherError::Busy`] during an operation.
    pub fn stop(&mut self) -> Result<(), TpmDispatcherError> {
        self.ensure_idle()?;
        self.service.stop();
        Ok(())
    }

    /// Stop dispatch and request an engine reset.
    ///
    /// # Errors
    /// Returns [`TpmDispatcherError::Busy`] or [`TpmDispatcherError::IdExhausted`]
    /// without stopping the service if a new reset cannot start.
    pub fn request_reset(&mut self) -> Result<OperationId, TpmDispatcherError> {
        self.start_operation()?;
        self.service.stop();
        self.phase = Phase::Reset;
        Ok(self.id)
    }

    /// Report a host reset. Failure leaves dispatch stopped.
    ///
    /// # Errors
    /// Rejects a stale ID or an operation that is not a reset.
    pub fn reset_complete(
        &mut self,
        id: OperationId,
        result: Result<(), TpmRc>,
    ) -> Result<(), TpmDispatcherError> {
        self.ensure_current(id)?;
        if !matches!(self.phase, Phase::Reset) {
            return Err(TpmDispatcherError::UnexpectedAction);
        }
        if result.is_ok() {
            self.service = TpmService::new();
        }
        self.phase = Phase::Idle;
        Ok(())
    }

    /// Submit one complete frame. The input may be reused immediately.
    /// Invalid frames and stopped endpoints produce TPM error replies.
    ///
    /// # Errors
    /// Returns [`TpmDispatcherError::Busy`] while work is pending or
    /// [`TpmDispatcherError::IdExhausted`] if no new ID is available.
    pub fn submit_command(&mut self, frame: &[u8]) -> Result<OperationId, TpmDispatcherError> {
        self.start_operation()?;
        match self.service.locality_for(frame.len()) {
            Ok(locality) => {
                self.command.extend_from_slice(frame);
                self.phase = Phase::Command(locality);
            }
            Err(rc) => self.phase = Self::reject(&mut self.reply, rc),
        }
        Ok(self.id)
    }

    /// Queue `TPM_RC_COMMAND_SIZE` when the transport detects an invalid
    /// frame length before it can submit a complete command.
    ///
    /// # Errors
    /// Returns [`TpmDispatcherError::Busy`] or [`TpmDispatcherError::IdExhausted`]
    /// without disturbing pending work.
    pub fn reject_frame(&mut self) -> Result<OperationId, TpmDispatcherError> {
        self.start_operation()?;
        self.phase = Self::reject(&mut self.reply, TpmRcBase::CommandSize);
        Ok(self.id)
    }

    fn reject(reply: &mut Reply, rc: TpmRcBase) -> Phase {
        let frame = TpmOutcome::status_frame(TpmRc::Fmt0(rc));
        reply.buffer()[..frame.len()].copy_from_slice(&frame);
        reply.truncate(frame.len());
        Phase::WriteReply(0)
    }

    /// Return the outstanding action until its completion is reported.
    /// Repeated polls never consume reply bytes or run engine code.
    pub fn poll(&mut self) -> Action<'_> {
        let id = self.id;
        let locality = match self.phase {
            Phase::Idle => return Action::Idle,
            Phase::Reset => return Action::Reset { id },
            Phase::WriteReply(offset) => {
                return Action::WriteReply {
                    id,
                    bytes: &self.reply.bytes()[offset..],
                };
            }
            Phase::Command(locality) | Phase::Execute(locality) => locality,
        };
        match TpmService::command(&self.command) {
            Ok(command) => {
                self.phase = Phase::Execute(locality);
                Action::Execute {
                    id,
                    locality,
                    command,
                    response: self.reply.buffer(),
                }
            }
            Err(rc) => {
                self.phase = Self::reject(&mut self.reply, rc);
                Action::WriteReply {
                    id,
                    bytes: self.reply.bytes(),
                }
            }
        }
    }

    /// Validate the engine result before making a reply available.
    ///
    /// # Errors
    /// Rejects stale or out-of-order completions without modifying the service.
    /// Invalid output is wiped and returns [`TpmDispatcherError::InvalidReply`]
    /// with the dispatcher idle.
    pub fn submit_outcome(
        &mut self,
        id: OperationId,
        outcome: TpmOutcome,
    ) -> Result<(), TpmDispatcherError> {
        self.ensure_current(id)?;
        if !matches!(self.phase, Phase::Execute(_)) {
            return Err(TpmDispatcherError::UnexpectedAction);
        }
        let len = outcome.finish(self.reply.buffer()).map_err(|err| {
            self.clear_operation();
            TpmDispatcherError::InvalidReply(err)
        })?;
        self.reply.truncate(len);
        self.clear_command();
        self.phase = Phase::WriteReply(0);
        Ok(())
    }

    /// Acknowledge a partial or complete write. Zero leaves the reply pending.
    ///
    /// # Errors
    /// Rejects a stale ID, missing reply or excessive count without advancing.
    pub fn reply_written(
        &mut self,
        id: OperationId,
        count: usize,
    ) -> Result<(), TpmDispatcherError> {
        self.ensure_current(id)?;
        let Phase::WriteReply(offset) = &mut self.phase else {
            return Err(TpmDispatcherError::UnexpectedAction);
        };
        if count > self.reply.bytes().len() - *offset {
            return Err(TpmDispatcherError::InvalidProgress);
        }
        *offset += count;
        if *offset == self.reply.bytes().len() {
            self.clear_operation();
        }
        Ok(())
    }

    /// Take ownership of a complete unread reply instead of calling
    /// [`Self::reply_written`]. The dispatcher wipes and reuses the previous
    /// allocation of `buf`, growing it if necessary. The caller is responsible
    /// for wiping the returned bytes.
    ///
    /// # Errors
    /// Rejects a stale ID, missing reply or partially acknowledged reply
    /// without changing `buf` or the dispatcher.
    pub fn take_reply(
        &mut self,
        id: OperationId,
        buf: &mut Vec<u8>,
    ) -> Result<(), TpmDispatcherError> {
        self.ensure_current(id)?;
        if !matches!(self.phase, Phase::WriteReply(0)) {
            return Err(TpmDispatcherError::UnexpectedAction);
        }
        self.reply.transfer(buf);
        self.clear_command();
        self.phase = Phase::Idle;
        Ok(())
    }

    /// Discard this operation and wipe both buffers. A cancelled reset stays
    /// stopped. This does not cancel external work or undo engine effects.
    ///
    /// # Errors
    /// Returns [`TpmDispatcherError::StaleOperation`] if `id` is no longer active.
    pub fn abort(&mut self, id: OperationId) -> Result<(), TpmDispatcherError> {
        self.ensure_current(id)?;
        self.clear_operation();
        Ok(())
    }

    fn clear_operation(&mut self) {
        self.clear_command();
        self.reply.clear();
        self.phase = Phase::Idle;
    }

    fn clear_command(&mut self) {
        self.command.as_mut_slice().zeroize();
        self.command.clear();
    }
}

/// A lifecycle violation or an invalid engine response.
#[derive(Debug)]
pub enum TpmDispatcherError {
    /// A command, reply or reset is still pending.
    Busy,
    /// The operation has finished, was aborted, or was superseded.
    StaleOperation,
    /// All operation IDs on this dispatcher have been issued.
    IdExhausted,
    /// The completion does not match the pending action.
    UnexpectedAction,
    /// The caller acknowledged more bytes than were offered.
    InvalidProgress,
    /// The engine produced an invalid response envelope.
    InvalidReply(TpmError),
}

impl fmt::Display for TpmDispatcherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("TPM dispatcher busy"),
            Self::StaleOperation => f.write_str("stale TPM operation"),
            Self::IdExhausted => f.write_str("TPM operation IDs exhausted"),
            Self::UnexpectedAction => f.write_str("unexpected TPM dispatcher completion"),
            Self::InvalidProgress => f.write_str("write exceeds pending TPM reply"),
            Self::InvalidReply(err) => write!(f, "invalid TPM reply: {err}"),
        }
    }
}

impl Error for TpmDispatcherError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidReply(err) => Some(err),
            _ => None,
        }
    }
}
