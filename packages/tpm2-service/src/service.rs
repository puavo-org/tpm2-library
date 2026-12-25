// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TpmOutcome, reply::write_status};
use core::{error::Error, fmt};
use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmCc, TpmRc, TpmRcBase},
    frame::{TPM_HEADER_SIZE, TpmCommand},
};
use zeroize::Zeroize;

/// A standard TPM locality, from zero through four.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TpmLocality(u8);

impl TryFrom<u8> for TpmLocality {
    type Error = TpmRc;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0..=4 => Ok(Self(value)),
            _ => Err(TpmRc::Warn(TpmRcBase::Locality)),
        }
    }
}

impl From<TpmLocality> for u8 {
    fn from(locality: TpmLocality) -> Self {
        locality.0
    }
}

/// A TPM implementation that owns the TPM state.
pub trait TpmEngine {
    /// A host failure that prevents a complete reply.
    type Error;

    /// Check authorization, decode parameters and write one complete reply.
    /// Return a TPM rejection instead to discard any partial output.
    ///
    /// # Errors
    /// Return a host error if the reply must not be sent.
    fn execute(
        &mut self,
        locality: TpmLocality,
        command: &TpmCommand,
        response: &mut [u8],
    ) -> Result<TpmOutcome, Self::Error>;
}

/// Optional host control over TPM initialization.
pub trait TpmReset: TpmEngine {
    /// Reset the TPM according to its startup and resume policy.
    ///
    /// # Errors
    /// Return the TPM status to report to the host on failure.
    fn reset(&mut self) -> Result<(), TpmRc>;
}

/// Synchronous TPM endpoint. A stopped service has no active locality.
pub struct TpmService {
    locality: Option<TpmLocality>,
}

impl Default for TpmService {
    fn default() -> Self {
        Self::new()
    }
}

impl TpmService {
    /// Start at locality zero without resetting the engine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            locality: Some(TpmLocality(0)),
        }
    }

    /// Select the locality for subsequent commands while running.
    pub fn set_locality(&mut self, locality: TpmLocality) {
        if self.locality.is_some() {
            self.locality = Some(locality);
        }
    }

    /// Reject commands with `TPM_RC_INITIALIZE` until a reset succeeds.
    pub fn stop(&mut self) {
        self.locality = None;
    }

    /// Reset the engine and resume at locality zero.
    ///
    /// # Errors
    /// Return the engine's TPM status and remain stopped on failure.
    pub fn reset(&mut self, engine: &mut impl TpmReset) -> Result<(), TpmRc> {
        self.stop();
        engine.reset()?;
        *self = Self::new();
        Ok(())
    }

    pub(crate) fn locality_for(&self, len: usize) -> Result<TpmLocality, TpmRcBase> {
        if !(TPM_HEADER_SIZE as usize..=TPM_MAX_COMMAND_SIZE).contains(&len) {
            return Err(TpmRcBase::CommandSize);
        }
        self.locality.ok_or(TpmRcBase::Initialize)
    }

    pub(crate) fn command(frame: &[u8]) -> Result<(&TpmCommand, TpmCc), TpmRcBase> {
        let command = TpmCommand::cast(frame).map_err(|err| match err {
            TpmError::InvalidTag { .. } => TpmRcBase::BadTag,
            TpmError::InvalidCc { .. } => TpmRcBase::CommandCode,
            _ => TpmRcBase::CommandSize,
        })?;
        let cc = command.cc().map_err(|_| TpmRcBase::CommandCode)?;
        Ok((command, cc))
    }

    pub(crate) fn parse_request<'a>(
        &self,
        frame: &'a [u8],
    ) -> Result<(TpmLocality, &'a TpmCommand, TpmCc), TpmRcBase> {
        let locality = self.locality_for(frame.len())?;
        let (command, cc) = Self::command(frame)?;
        Ok((locality, command, cc))
    }

    /// Execute one complete command and return the validated prefix of `response`.
    /// TPM rejections, including invalid command envelopes, are wire replies.
    /// Only the first [`TPM_MAX_COMMAND_SIZE`] bytes of `response` are used.
    /// Scratch bytes after the reply in that region are wiped before return.
    ///
    /// # Errors
    /// Reject a smaller buffer before invoking the engine. An engine failure or
    /// invalid reply wipes the working buffer and returns no reply.
    pub fn dispatch<'a, E: TpmEngine + ?Sized>(
        &self,
        engine: &mut E,
        frame: &[u8],
        response: &'a mut [u8],
    ) -> Result<&'a [u8], TpmServiceError<E::Error>> {
        let available = response.len();
        let response =
            response
                .first_chunk_mut::<TPM_MAX_COMMAND_SIZE>()
                .ok_or(TpmServiceError::Protocol(TpmError::BufferOverflow {
                    offset: 0,
                    needed: TPM_MAX_COMMAND_SIZE,
                    available,
                }))?;
        response.fill(0);
        let len = self.dispatch_zeroed(engine, frame, response)?;
        Ok(&response[..len])
    }

    pub(crate) fn dispatch_zeroed<E: TpmEngine + ?Sized>(
        &self,
        engine: &mut E,
        frame: &[u8],
        response: &mut [u8; TPM_MAX_COMMAND_SIZE],
    ) -> Result<usize, TpmServiceError<E::Error>> {
        let request = self.parse_request(frame);
        let (locality, command, cc) = match request {
            Ok(request) => request,
            Err(rc) => return Ok(write_status(response, TpmRc::Fmt0(rc))),
        };
        engine
            .execute(locality, command, response)
            .map_err(TpmServiceError::Engine)
            .and_then(|outcome| {
                outcome
                    .finish(response, cc)
                    .map_err(TpmServiceError::Protocol)
            })
            .inspect_err(|_| response.zeroize())
    }
}

/// A host failure, distinct from a TPM rejection returned on the wire.
#[derive(Debug)]
pub enum TpmServiceError<E> {
    /// The TPM engine could not produce a reply.
    Engine(E),
    /// The output buffer is too small or the engine produced an invalid frame.
    Protocol(TpmError),
}

impl<E: fmt::Display> fmt::Display for TpmServiceError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Engine(err) => write!(f, "TPM engine failed: {err}"),
            Self::Protocol(err) => err.fmt(f),
        }
    }
}

impl<E: Error + 'static> Error for TpmServiceError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Engine(err) => Some(err),
            Self::Protocol(err) => Some(err),
        }
    }
}
