// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::TpmDeviceError;
use std::io::{self, Read, Write};
use tpm2_protocol::{TpmUnmarshal, basic::TpmUint32, constant::TPM_MAX_COMMAND_SIZE};
use zeroize::Zeroize;

/// A bidirectional, frame-oriented transport for marshaled TPM frames.
///
/// The two endpoints of a TPM exchange are symmetric on the wire: a host sends
/// command frames and receives response frames, while a responder such as a
/// software TPM does the reverse. A `TpmTransport` therefore moves whole frames in
/// either direction, decoupling both ends from any concrete byte stream.
pub trait TpmTransport {
    /// Sends one complete marshaled frame.
    ///
    /// # Errors
    ///
    /// Returns [`Io`](crate::TpmDeviceError::Io) when writing the frame fails.
    fn send(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError>;

    /// Receives one complete frame into `buf`, replacing its contents.
    ///
    /// # Errors
    ///
    /// Returns [`Io`](crate::TpmDeviceError::Io) when reading fails,
    /// [`Timeout`](crate::TpmDeviceError::Timeout) when no complete frame
    /// arrives in time, [`Interrupted`](crate::TpmDeviceError::Interrupted)
    /// when cancellation is requested, or
    /// [`InvalidFrameSize`](crate::TpmDeviceError::InvalidFrameSize) /
    /// [`Unmarshal`](crate::TpmDeviceError::Unmarshal) when the frame envelope
    /// is malformed.
    fn recv(&mut self, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError>;

    /// Receives one complete frame, borrowing it from `buf`, or returns `None` at EOF.
    ///
    /// The default treats any [`UnexpectedEof`](io::ErrorKind::UnexpectedEof)
    /// from [`Self::recv`] as a disconnect. Transports that distinguish clean
    /// EOF from a truncated frame should override this method.
    ///
    /// # Errors
    ///
    /// Propagates transport errors other than those treated as a disconnect.
    fn recv_or_eof<'a>(
        &mut self,
        buf: &'a mut Vec<u8>,
    ) -> Result<Option<&'a [u8]>, TpmDeviceError> {
        match self.recv(buf) {
            Ok(()) => Ok(Some(buf)),
            Err(TpmDeviceError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                buf.zeroize();
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}

pub(crate) const TPM_HEADER_SIZE: usize = tpm2_protocol::frame::TPM_HEADER_SIZE as usize;

/// Returns the total frame length declared by a TPM frame header.
///
/// # Errors
///
/// Returns [`Unmarshal`](crate::TpmDeviceError::Unmarshal) when the header is
/// shorter than its size field, or
/// [`InvalidFrameSize`](crate::TpmDeviceError::InvalidFrameSize) when it
/// declares a size outside the range `[TPM_HEADER_SIZE, TPM_MAX_COMMAND_SIZE]`.
pub(crate) fn frame_size(header: &[u8]) -> Result<usize, TpmDeviceError> {
    let (size, _) = TpmUint32::unmarshal(header.get(2..).unwrap_or_default())
        .map_err(TpmDeviceError::Unmarshal)?;
    let size = size.value() as usize;
    if !(TPM_HEADER_SIZE..=TPM_MAX_COMMAND_SIZE).contains(&size) {
        return Err(TpmDeviceError::InvalidFrameSize(size));
    }
    Ok(size)
}

/// Reads one complete TPM frame from a blocking stream into `buf`.
///
/// The header is read first to learn the frame's declared size, then exactly
/// that many bytes (header included) are read; `buf` is cleared beforehand. The
/// framing is identical for command and response frames, so this serves a host
/// reading responses and a responder reading commands alike.
///
/// # Errors
///
/// Returns [`Io`](crate::TpmDeviceError::Io) when reading fails, with
/// [`UnexpectedEof`](std::io::ErrorKind::UnexpectedEof) when the stream ends
/// before a complete frame, or
/// [`InvalidFrameSize`](crate::TpmDeviceError::InvalidFrameSize) when the
/// header declares an out-of-range size.
pub fn read_frame<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError> {
    read_frame_or_eof(reader, buf)?
        .map(|_| ())
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof).into())
}

/// Reads one complete TPM frame, returning `None` on EOF before any frame byte.
///
/// Returns the frame borrowed from `buf`, or empties `buf` on EOF or error.
///
/// # Errors
///
/// Returns the same errors as [`read_frame`], except that a clean EOF is not
/// an error. EOF within a header or body still returns `UnexpectedEof`.
pub fn read_frame_or_eof<'a, R: Read>(
    reader: &mut R,
    buf: &'a mut Vec<u8>,
) -> Result<Option<&'a [u8]>, TpmDeviceError> {
    buf.as_mut_slice().zeroize();
    buf.resize(TPM_HEADER_SIZE, 0);
    let result = (|| {
        let count = loop {
            match reader.read(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => (),
                result => break result?,
            }
        };
        if count == 0 {
            return Ok(false);
        }
        reader.read_exact(&mut buf[count..])?;
        let size = frame_size(buf)?;
        buf.resize(size, 0);
        reader.read_exact(&mut buf[TPM_HEADER_SIZE..])?;
        Ok(true)
    })();
    if !matches!(result, Ok(true)) {
        buf.zeroize();
    }
    result.map(|has_frame| has_frame.then_some(buf.as_slice()))
}

/// Writes one complete marshaled TPM frame to a blocking stream and flushes it.
///
/// # Errors
///
/// Returns [`Io`](crate::TpmDeviceError::Io) when writing or flushing fails.
pub fn write_frame<W: Write>(writer: &mut W, frame: &[u8]) -> Result<(), TpmDeviceError> {
    writer.write_all(frame)?;
    writer.flush()?;
    Ok(())
}

/// A [`TpmTransport`] over any blocking byte stream.
///
/// Suitable for TPM endpoints reached over TCP (such as a software TPM),
/// Unix-domain sockets, or in-memory pipes.
pub struct TpmStreamTransport<S: Read + Write> {
    stream: S,
}

impl<S: Read + Write> TpmStreamTransport<S> {
    /// Wraps a stream as a transport.
    #[must_use]
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    /// Consumes the transport and returns the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: Read + Write> TpmTransport for TpmStreamTransport<S> {
    fn send(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError> {
        write_frame(&mut self.stream, frame)
    }

    fn recv(&mut self, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError> {
        read_frame(&mut self.stream, buf)
    }

    fn recv_or_eof<'a>(
        &mut self,
        buf: &'a mut Vec<u8>,
    ) -> Result<Option<&'a [u8]>, TpmDeviceError> {
        read_frame_or_eof(&mut self.stream, buf)
    }
}
