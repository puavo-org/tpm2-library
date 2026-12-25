// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TpmLocality, TpmOutcome, TpmService, reply::write_status};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{error::Error, fmt, ops::Range};
use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmCc, TpmRc, TpmRcBase},
    frame::TpmCommand,
};
use zeroize::Zeroize;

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
    Command { locality: TpmLocality, cc: TpmCc },
    Execute { locality: TpmLocality, cc: TpmCc },
    Reset,
    WriteReply(Range<usize>),
}

impl Phase {
    fn reject(&mut self, reply: &mut [u8; TPM_MAX_COMMAND_SIZE], rc: TpmRcBase) {
        let len = write_status(reply, TpmRc::Fmt0(rc));
        *self = Self::WriteReply(0..len);
    }
}

/// One caller-driven TPM endpoint with room for one outstanding operation.
///
/// Both `TPM_MAX_COMMAND_SIZE` buffers live inline. No allocator, clock or
/// executor is needed. Keep the dispatcher in place while it holds a command
/// or reply to avoid leaving copies of sensitive bytes behind.
pub struct TpmDispatcher {
    service: TpmService,
    phase: Phase,
    id: OperationId,
    command: [u8; TPM_MAX_COMMAND_SIZE],
    command_len: usize,
    reply: [u8; TPM_MAX_COMMAND_SIZE],
}

impl Default for TpmDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TpmDispatcher {
    fn drop(&mut self) {
        self.command.zeroize();
        self.reply.zeroize();
    }
}

impl TpmDispatcher {
    /// Start at locality zero with no pending work.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            service: TpmService::new(),
            phase: Phase::Idle,
            id: OperationId(0),
            command: [0; TPM_MAX_COMMAND_SIZE],
            command_len: 0,
            reply: [0; TPM_MAX_COMMAND_SIZE],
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
        let request = self
            .service
            .locality_for(frame.len())
            .and_then(|locality| TpmService::command(frame).map(|(_, cc)| (locality, cc)));
        match request {
            Ok((locality, cc)) => {
                self.command[..frame.len()].copy_from_slice(frame);
                self.command_len = frame.len();
                self.phase = Phase::Command { locality, cc };
            }
            Err(rc) => {
                self.phase.reject(&mut self.reply, rc);
            }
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
        self.phase.reject(&mut self.reply, TpmRcBase::CommandSize);
        Ok(self.id)
    }

    /// Return the outstanding action until its completion is reported.
    /// Repeated polls never consume reply bytes or run engine code.
    ///
    /// # Panics
    ///
    /// Panics if the dispatcher's stored command violates the envelope
    /// invariant established at submission.
    pub fn poll(&mut self) -> Action<'_> {
        let id = self.id;
        match self.phase {
            Phase::Idle => Action::Idle,
            Phase::Reset => Action::Reset { id },
            Phase::WriteReply(ref pending) => Action::WriteReply {
                id,
                bytes: &self.reply[pending.clone()],
            },
            Phase::Command { locality, cc } | Phase::Execute { locality, cc } => {
                self.phase = Phase::Execute { locality, cc };
                let command = TpmCommand::cast(&self.command[..self.command_len])
                    .expect("command envelope validated at submission");
                Action::Execute {
                    id,
                    locality,
                    command,
                    response: &mut self.reply,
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
        let Phase::Execute { cc, .. } = self.phase else {
            return Err(TpmDispatcherError::UnexpectedAction);
        };
        let len = outcome.finish(&mut self.reply, cc).map_err(|err| {
            self.clear_operation();
            TpmDispatcherError::InvalidReply(err)
        })?;
        self.clear_command();
        self.phase = Phase::WriteReply(0..len);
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
        let Phase::WriteReply(pending) = &mut self.phase else {
            return Err(TpmDispatcherError::UnexpectedAction);
        };
        if count > pending.len() {
            return Err(TpmDispatcherError::InvalidProgress);
        }
        let end = pending.start + count;
        self.reply[pending.start..end].zeroize();
        pending.start = end;
        if pending.start == pending.end {
            self.clear_operation();
        }
        Ok(())
    }

    /// Copy a complete unread reply into `buf` and finish the operation.
    /// The previous contents are wiped. The caller must wipe the returned bytes.
    ///
    /// # Errors
    /// Rejects a stale ID, missing reply or partially acknowledged reply
    /// without changing `buf` or the dispatcher.
    #[cfg(feature = "alloc")]
    pub fn take_reply(
        &mut self,
        id: OperationId,
        buf: &mut Vec<u8>,
    ) -> Result<(), TpmDispatcherError> {
        self.ensure_current(id)?;
        let Phase::WriteReply(Range { start: 0, end }) = self.phase else {
            return Err(TpmDispatcherError::UnexpectedAction);
        };
        buf.zeroize();
        buf.extend_from_slice(&self.reply[..end]);
        self.clear_operation();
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
        match &self.phase {
            Phase::Execute { .. } => self.reply.zeroize(),
            Phase::WriteReply(pending) => self.reply[pending.clone()].zeroize(),
            Phase::Idle | Phase::Command { .. } | Phase::Reset => {}
        }
        self.phase = Phase::Idle;
    }

    fn clear_command(&mut self) {
        self.command[..self.command_len].zeroize();
        self.command_len = 0;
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
    /// The engine produced an invalid response frame.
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
