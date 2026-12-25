// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use tpm2_protocol::data::TpmCc;

/// Language interpretation and compilation errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TpmPolicyError {
    /// A digest calculation failed.
    #[error("crypto")]
    Crypto(#[from] tpm2_crypto::TpmCryptoError),

    /// An invalid command code was encountered.
    #[error("invalid command code: {0}")]
    InvalidCc(TpmCc),

    /// An invalid expression was encountered.
    #[error("invalid expression")]
    InvalidExpression,

    /// Handle type byte is not valid.
    #[error("invalid handle type: 0x{0:02x}")]
    InvalidHandleType(u8),

    /// An invalid PCR digest was encountered.
    #[error("invalid PCR digest")]
    InvalidPcrDigest,

    /// An invalid PCR digest algorithm was encountered.
    #[error("invalid PCR digest algorithm")]
    InvalidPcrDigestAlgorithm,

    /// An invalid PCR selection was encountered.
    #[error("invalid PCR selection")]
    InvalidPcrSelection,

    /// A duplicate PCR bank was encountered.
    #[error("duplicate PCR bank")]
    DuplicatePcrBank,

    /// A duplicate PCR index was encountered.
    #[error("duplicate PCR index")]
    DuplicatePcrIndex,

    /// An invalid token was encountered.
    #[error("invalid token: {0}")]
    InvalidToken(String),

    /// TPM data marshaling failed.
    #[error("marshal")]
    Marshal(#[from] tpm2_protocol::TpmError),

    /// A command stream requires more branches than it has provided.
    #[error("missing branches")]
    MissingBranches,

    /// The context has no Name for the object handle of `secret`.
    #[error("missing Name for handle {0:08x}")]
    MissingName(u32),

    /// PCR bank is not available.
    #[error("missing PCR bank: {0}")]
    MissingPcrBank(tpm2_crypto::TpmHash),

    /// PCR digest is missing.
    #[error("missing PCR digest")]
    MissingPcrDigest,

    /// Parenthesis mismatch in expression.
    #[error("parenthesis mismatch")]
    ParenthesisMismatch,

    /// PCR digest is too large.
    #[error("PCR digest too large")]
    PcrDigestTooLarge,

    /// PCR index is too large.
    #[error("PCR index too large")]
    PcrIndexTooLarge,

    /// PCR selection size is too large.
    #[error("PCR selection too large")]
    PcrSelectionTooLarge,

    /// Too many branches were provided.
    #[error("too many branches")]
    TooManyBranches,

    /// A command stream left unmerged branches after parsing.
    #[error("unexpected branches")]
    UnexpectedBranches,

    /// The expression ended before it was complete.
    #[error("unexpected end")]
    UnexpectedEnd,

    /// A complete expression was followed by another token.
    #[error("unexpected token: {0}")]
    UnexpectedToken(String),

    /// `PolicySecret` uses parameters that `secret(...)` cannot represent.
    #[error("PolicySecret requires an empty nonce and cpHashA and zero expiration")]
    UnsupportedPolicySecretParameters,
}
