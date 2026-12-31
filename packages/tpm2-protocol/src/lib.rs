// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Encode and decode TPM 2.0 messages in caller-supplied storage.
//!
//! The `no_std` library uses `core` and `zeroize`. Wire views borrow bytes;
//! owned bodies use fixed-capacity fields. Decoding errors are [`TpmError`]
//! values, distinct from a TPM status code ([`data::TpmRc`]).
//!
//! # Inspect a command and its reply
//!
//! [`frame::TpmCommand::cast`] and [`frame::TpmResponse::cast`] borrow one
//! complete frame and check its envelope. [`frame::TpmCommand::validate`] and
//! [`frame::TpmResponse::validate`] check framing and authorization structure
//! without decoding typed parameters. Pass the request's command code to
//! `TpmResponse::validate` because the reply omits it.
//!
//! ```
//! use tpm2_protocol::frame::{TpmCommand, TpmResponse};
//! use tpm2_protocol::TpmResult;
//!
//! fn main() -> TpmResult<()> {
//!     // TPM2_SelfTest with fullTest clear, and its successful reply.
//!     let request = [0x80, 1, 0, 0, 0, 11, 0, 0, 1, 0x43, 0];
//!     let reply = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];
//!
//!     let command = TpmCommand::cast(&request)?;
//!     command.validate()?;
//!     let response = TpmResponse::cast(&reply)?;
//!     response.validate(command.cc()?)?;
//!     assert_eq!(response.rc()?.to_string(), "TPM_RC_SUCCESS");
//!     Ok(())
//! }
//! ```
//!
//! `validate` accepts well-formed error replies, so check
//! [`frame::TpmResponse::rc`] for the result. For dispatch by command code,
//! [`frame::TpmResponseView::cast_frame`] separates a rejection from a
//! successful frame. Neither path verifies session HMACs.
//!
//! Decode typed bodies with [`frame::TpmCommand::unmarshal`] or
//! [`frame::TpmResponse::unmarshal`]. Match the response type to the request,
//! e.g. `response.unmarshal::<TpmSelfTestResponse>()` for `TPM2_SelfTest`.
//!
//! # Read a stream of frames
//!
//! [`frame::TpmCommand::cast_prefix`] returns the first frame and the remaining
//! bytes. Before reusing the input buffer, decode fields you want to keep
//! into owned values with [`TpmUnmarshal`]. The `tpm2-device` crate reads and
//! writes frames on blocking streams.
//!
//! # Encode a value
//!
//! [`TpmSized::len`] gives the encoded length of a value. [`TpmSized::SIZE`]
//! is a bound, not the number of bytes to send. Wrap the output slice in a
//! [`TpmWriter`], call [`TpmMarshal::marshal`], then [`TpmWriter::as_bytes`].
//!
//! A command or response body does not include a frame header. To encode a
//! complete message, allow space for the header and any session data and use
//! [`frame::tpm_marshal_command`] or [`frame::tpm_marshal_response`].

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::all)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

/// Wire integers, sized buffers and counted lists.
pub mod basic;
/// TPM constants and implementation limits for wire types and buffers.
pub mod constant;
/// TPM data structures, unions, and algorithm identifiers.
pub mod data;
mod error;
#[macro_use]
#[doc(hidden)]
pub mod r#macro;
/// Command and response frames and their typed bodies.
pub mod frame;
mod registry;

pub use self::error::{TpmError, TpmResult, tpm_offset, tpm_value};

/// Rejects bytes after a validated prefix of length `offset`.
fn ensure_no_trailing_data(buf: &[u8], offset: usize) -> TpmResult<()> {
    if buf.len() > offset {
        return Err(TpmError::TrailingData {
            offset,
            actual: buf.len() - offset,
        });
    }

    Ok(())
}

/// A wire view that accepts any byte slice.
#[repr(transparent)]
pub struct TpmWire([u8]);

impl TpmWire {
    /// Borrows all of `buf`.
    #[must_use]
    pub fn cast(buf: &[u8]) -> &Self {
        // SAFETY: `TpmWire` accepts any byte slice as its backing storage.
        unsafe { Self::cast_unchecked(buf) }
    }

    /// Returns a view of all of `buf` and an empty remainder.
    #[must_use]
    pub fn cast_prefix(buf: &[u8]) -> (&Self, &[u8]) {
        (Self::cast(buf), &buf[buf.len()..])
    }

    /// Borrows all of `buf` mutably.
    #[must_use]
    pub fn cast_mut(buf: &mut [u8]) -> &mut Self {
        // SAFETY: `TpmWire` accepts any mutable byte slice as its backing
        // storage. The `&mut` input provides exclusive access.
        unsafe { Self::cast_mut_unchecked(buf) }
    }

    /// Returns a mutable view of all of `buf` and an empty remainder.
    #[must_use]
    pub fn cast_prefix_mut(buf: &mut [u8]) -> (&mut Self, &mut [u8]) {
        let len = buf.len();
        let (head, tail) = buf.split_at_mut(len);

        (Self::cast_mut(head), tail)
    }

    /// Returns the backing bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the mutable backing bytes.
    #[must_use]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Returns the number of backing bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when the backing byte slice is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

crate::tpm_byte_view!(TpmWire);

/// A wire view of exactly `N` bytes.
#[repr(transparent)]
pub struct TpmWireBytes<const N: usize>([u8; N]);

impl<const N: usize> TpmWireBytes<N> {
    /// Borrows `buf` as exactly `N` bytes.
    ///
    /// # Errors
    ///
    /// Propagates length errors from [`Self::validate`].
    pub fn cast(buf: &[u8]) -> TpmResult<&Self> {
        Self::validate(buf)?;

        // SAFETY: The validation above guarantees that `buf` has exactly the
        // byte length required by `TpmWireBytes<N>`.
        Ok(unsafe { Self::cast_unchecked(buf) })
    }

    /// Checks that `buf` contains exactly `N` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::UnexpectedEnd`] at offset 0 for short input or
    /// [`TpmError::TrailingData`] at offset `N` for extra bytes.
    pub fn validate(buf: &[u8]) -> TpmResult<()> {
        Self::validate_prefix(buf)?;
        ensure_no_trailing_data(buf, N)
    }

    /// Checks that `buf` contains at least `N` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::UnexpectedEnd`] at offset 0 for short input.
    pub fn validate_prefix(buf: &[u8]) -> TpmResult<()> {
        if buf.len() < N {
            return Err(TpmError::UnexpectedEnd {
                offset: 0,
                needed: N,
                available: buf.len(),
            });
        }

        Ok(())
    }

    /// Borrows the first `N` bytes and returns the remainder.
    ///
    /// # Errors
    ///
    /// Propagates length errors from [`Self::validate_prefix`].
    pub fn cast_prefix(buf: &[u8]) -> TpmResult<(&Self, &[u8])> {
        Self::validate_prefix(buf)?;

        let (head, tail) = buf.split_at(N);

        // SAFETY: The validation above guarantees that `head` has exactly
        // the byte length required by `TpmWireBytes<N>`.
        Ok((unsafe { Self::cast_unchecked(head) }, tail))
    }

    /// Borrows `buf` as exactly `N` mutable bytes.
    ///
    /// # Errors
    ///
    /// Propagates length errors from [`Self::validate`].
    pub fn cast_mut(buf: &mut [u8]) -> TpmResult<&mut Self> {
        Self::validate(buf)?;

        // SAFETY: The validation above guarantees that `buf` has exactly the
        // byte length required by `TpmWireBytes<N>`. The `&mut` input provides
        // exclusive access.
        Ok(unsafe { Self::cast_mut_unchecked(buf) })
    }

    /// Borrows the first `N` bytes and the remainder mutably.
    ///
    /// # Errors
    ///
    /// Propagates length errors from [`Self::validate_prefix`].
    pub fn cast_prefix_mut(buf: &mut [u8]) -> TpmResult<(&mut Self, &mut [u8])> {
        Self::validate_prefix(buf)?;

        let (head, tail) = buf.split_at_mut(N);

        // SAFETY: The validation above guarantees that `head` has exactly
        // the byte length required by `TpmWireBytes<N>`.
        Ok((unsafe { Self::cast_mut_unchecked(head) }, tail))
    }

    /// Returns the backing bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// Returns the mutable backing bytes.
    #[must_use]
    pub fn as_bytes_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Returns `N`.
    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` if `N` is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

crate::tpm_byte_view!(array TpmWireBytes<const N: usize>);

impl<const N: usize> AsRef<[u8]> for TpmWireBytes<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<const N: usize> AsMut<[u8]> for TpmWireBytes<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_bytes_mut()
    }
}

/// Casts caller-owned bytes into a TPM wire view.
pub trait TpmCast {
    /// Validates and borrows all of `buf` as one wire value.
    ///
    /// # Errors
    ///
    /// Fails if `buf` is not exactly one valid `Self`.
    fn cast(buf: &[u8]) -> TpmResult<&Self>;

    /// Borrows the first wire value and returns the remaining bytes.
    ///
    /// The default calls [`Self::cast`] and leaves no remainder.
    ///
    /// # Errors
    ///
    /// Fails if the first value is invalid or incomplete.
    fn cast_prefix(buf: &[u8]) -> TpmResult<(&Self, &[u8])> {
        let value = Self::cast(buf)?;

        Ok((value, &buf[buf.len()..]))
    }

    /// Borrows all of `buf` as one wire value without validation.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `buf` satisfies the same invariants checked
    /// by [`TpmCast::cast`].
    unsafe fn cast_unchecked(buf: &[u8]) -> &Self;
}

/// Mutable access to a TPM wire view.
pub trait TpmCastMut: TpmCast {
    /// Validates and borrows all of `buf` as one mutable wire value.
    ///
    /// # Errors
    ///
    /// Fails if `buf` is not exactly one valid `Self`.
    fn cast_mut(buf: &mut [u8]) -> TpmResult<&mut Self>;

    /// Borrows the first wire value and the remaining bytes mutably.
    ///
    /// The default calls [`Self::cast_mut`] and leaves no remainder.
    ///
    /// # Errors
    ///
    /// Fails if the first value is invalid or incomplete.
    fn cast_prefix_mut(buf: &mut [u8]) -> TpmResult<(&mut Self, &mut [u8])> {
        let len = buf.len();
        let (head, tail) = buf.split_at_mut(len);
        let value = Self::cast_mut(head)?;

        Ok((value, tail))
    }

    /// Borrows all of `buf` as one mutable wire value without validation.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `buf` satisfies the same invariants checked
    /// by [`TpmCastMut::cast_mut`]. The returned reference inherits the
    /// exclusive access represented by `buf`.
    unsafe fn cast_mut_unchecked(buf: &mut [u8]) -> &mut Self;
}

/// Reads one field from a TPM wire structure.
pub trait TpmField<'a> {
    /// The decoded field, borrowed or copied.
    type View;

    /// Reads the first field from `buf` and returns the remaining bytes.
    ///
    /// # Errors
    ///
    /// Fails if the first field is invalid or incomplete.
    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])>;
}

/// Reads a union field selected by an earlier tag.
pub trait TpmTaggedField<'a, Tag> {
    /// The decoded union variant.
    type View;

    /// Reads the tagged field from `buf` and returns the remaining bytes.
    ///
    /// # Errors
    ///
    /// Fails if `tag` selects no variant or the field is invalid or incomplete.
    fn cast_tagged_prefix_field(tag: Tag, buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])>;
}

impl<'a, T: TpmCast + ?Sized + 'a> TpmField<'a> for T {
    type View = &'a T;

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        T::cast_prefix(buf)
    }
}

crate::tpm_cast_impls!(whole { } { TpmWire });
crate::tpm_cast_impls!(prefix { <const N: usize> } { TpmWireBytes<N> });

/// Writes TPM wire bytes into a caller-supplied slice.
pub struct TpmWriter<'a> {
    buffer: &'a mut [u8],
    cursor: usize,
}

impl<'a> TpmWriter<'a> {
    /// Starts writing at the beginning of `buffer`.
    #[must_use]
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, cursor: 0 }
    }

    /// Returns the number of bytes written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cursor
    }

    /// Returns `true` if no bytes have been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cursor == 0
    }

    /// Returns the bytes written so far.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buffer[..self.cursor]
    }

    /// Appends `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::BufferOverflow`] at the current write offset
    /// if `bytes` do not fit.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> TpmResult<()> {
        let end = self
            .cursor
            .checked_add(bytes.len())
            .ok_or(TpmError::BufferOverflow {
                offset: self.cursor,
                needed: bytes.len(),
                available: 0,
            })?;

        if end > self.buffer.len() {
            return Err(TpmError::BufferOverflow {
                offset: self.cursor,
                needed: bytes.len(),
                available: self.buffer.len().saturating_sub(self.cursor),
            });
        }
        self.buffer[self.cursor..end].copy_from_slice(bytes);
        self.cursor = end;
        Ok(())
    }
}

/// Encoded sizes in bytes, including any length or count fields.
pub trait TpmSized {
    /// An upper bound on [`Self::len`] for all values of this type.
    const SIZE: usize;

    /// Returns the exact encoded size of this value.
    fn len(&self) -> usize;

    /// Returns `true` if the encoding occupies zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Encodes a value in TPM wire format.
pub trait TpmMarshal {
    /// Appends the encoded value to `writer`.
    ///
    /// # Errors
    ///
    /// Fails if the value cannot be encoded or the output does not fit.
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()>;
}

/// Reconstructs an owned TPM value from wire bytes.
pub trait TpmUnmarshal: Sized {
    /// Decodes the first value and returns the remaining bytes.
    ///
    /// # Errors
    ///
    /// Fails if the first value is invalid or incomplete.
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])>;
}

/// Decodes an owned union payload selected by an earlier tag.
pub trait TpmUnmarshalTagged<Tag>: Sized {
    /// Reads the selected payload and returns the remaining bytes.
    ///
    /// # Errors
    ///
    /// Fails if `tag` selects no variant or the payload is malformed.
    fn unmarshal_tagged(tag: Tag, buffer: &[u8]) -> TpmResult<(Self, &[u8])>;
}
