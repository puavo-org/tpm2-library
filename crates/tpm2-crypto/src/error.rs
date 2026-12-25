// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use openssl::{error::ErrorStack, nid::Nid};
use tpm2_protocol::{
    basic::TpmUint32,
    data::{TpmAlgId, TpmEccCurve},
};

/// The public area field that failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmPublicAreaField {
    /// The public area object type did not match the requested key type.
    ObjectType,

    /// The public area parameters union did not match the requested key type.
    Parameters,

    /// The public area unique union did not match the requested key type.
    Unique,
}

/// The top-level error type for cryptographic operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TpmCryptoError {
    /// The output buffer is too small for the requested operation.
    #[error("buffer too small: expected {expected} bytes, got {actual}")]
    BufferTooSmall {
        /// The required size in bytes.
        expected: usize,
        /// The supplied size in bytes.
        actual: usize,
    },

    /// ECC curve is not supported in the context of use.
    #[error("invalid ECC curve: {0}")]
    InvalidEccCurve(TpmEccCurve),

    /// OpenSSL ECC NID is not supported in the context of use.
    #[error("invalid ECC NID: {}", .0.as_raw())]
    InvalidEccNid(Nid),

    /// Invalid ECC point shape.
    #[error(
        "invalid ECC point for {curve}: x is {x_len} bytes, y is {y_len} bytes, \
         expected {expected_len}"
    )]
    InvalidEccPoint {
        /// TPM ECC curve associated with the point.
        curve: TpmEccCurve,

        /// Actual x coordinate length.
        x_len: usize,

        /// Actual y coordinate length.
        y_len: usize,

        /// Expected coordinate length.
        expected_len: usize,
    },

    /// Invalid ECC key structure.
    #[error("invalid ECC key")]
    InvalidEccKey,

    /// Invalid ECC group degree.
    #[error("invalid ECC group degree: {0}")]
    InvalidEccGroupDegree(u32),

    /// Hash algorithm is not supported in the context of use.
    #[error("invalid hash algorithm: {0}")]
    InvalidHash(TpmAlgId),

    /// OpenSSL message digest NID is not supported in the context of use.
    #[error("invalid message digest NID: {}", .0.as_raw())]
    InvalidMessageDigestNid(Nid),

    /// Invalid RSA key bits.
    #[error("invalid RSA key bits: {0}")]
    InvalidKeyBits(u16),

    /// Invalid KDF key bits.
    #[error("invalid KDF key bits: {0}")]
    InvalidKdfKeyBits(usize),

    /// Invalid object type.
    #[error("invalid object type")]
    InvalidObjectType,

    /// Invalid public area.
    #[error("invalid public area: {field:?} does not match {object_type}")]
    InvalidPublicArea {
        /// Object type reported by the public area.
        object_type: TpmAlgId,

        /// Field that failed validation.
        field: TpmPublicAreaField,
    },

    /// Invalid RSA key structure.
    #[error("invalid RSA key")]
    InvalidRsaKey,

    /// Invalid RSA public modulus.
    #[error("invalid RSA modulus: {} bytes", .0.len())]
    InvalidRsaModulus(Vec<u8>),

    /// Invalid RSA public exponent.
    #[error("invalid RSA exponent: {0}")]
    InvalidRsaExponent(TpmUint32),

    /// Invalid private key size.
    #[error("invalid private key size: {len} bytes, maximum {max}")]
    InvalidPrivateKeySize {
        /// Actual private key length.
        len: usize,

        /// Maximum length accepted by the TPM buffer type.
        max: usize,
    },

    /// A random sampling range is empty or inverted.
    #[error("invalid random range")]
    InvalidRandomRange,

    /// The computed message authentication code does not match the expected value.
    #[error("MAC mismatch")]
    MacMismatch,

    /// Marshaling a TPM protocol encoded object failed.
    #[error("marshal")]
    Marshal(#[source] tpm2_protocol::TpmError),

    /// A zero-length key was provided.
    #[error("missing key")]
    MissingKey,

    /// RSA private prime is missing.
    #[error("missing RSA private prime")]
    MissingRsaPrivatePrime,

    /// A libcrypto operation failed.
    #[error("openssl")]
    Openssl(#[from] ErrorStack),

    /// Unmarshaling a TPM protocol encoded object failed.
    #[error("unmarshal")]
    Unmarshal(#[source] tpm2_protocol::TpmError),
}
