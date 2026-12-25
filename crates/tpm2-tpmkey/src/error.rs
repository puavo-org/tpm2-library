// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::TpmKeyType;

/// Error type for encoding/decoding and data validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TpmKeyError {
    /// Decoding ASN.1 BER encoded data failed.
    #[error("ASN.1 decode")]
    Asn1Decode(#[from] rasn::error::DecodeError),

    /// Encoding ASN.1 DER encoded data failed.
    #[error("ASN.1 encode")]
    Asn1Encode(#[from] rasn::der::enc::EncodeError),

    /// Command code in a policy command is not a valid `TPM_CC`.
    #[error("invalid command code: 0x{0:08x}")]
    InvalidCc(u32),

    /// Public key algorithm is invalid for the key type.
    #[error("invalid key algorithm for {0:?}: {1}")]
    InvalidKeyAlgorithm(TpmKeyType, tpm2_protocol::data::TpmAlgId),

    /// ASN.1 object identifier is not one of the supported TPM key OIDs.
    #[error("invalid OID: {0}")]
    InvalidOid(rasn::prelude::ObjectIdentifier),

    /// `rsaParent` is set but the parent is not a permanent handle.
    #[error("invalid parent: 0x{0:08x}")]
    InvalidParent(u32),

    /// PEM tag is not 'TSS2 PRIVATE KEY'.
    #[error("invalid PEM tag: {0}")]
    InvalidPemTag(String),

    /// The `secret` field is not a well-formed `TPM2B_ENCRYPTED_SECRET`.
    #[error("invalid secret")]
    InvalidSecret,

    /// Marshaling a TPM protocol encoded object failed.
    #[error("marshal")]
    Marshal(#[source] tpm2_protocol::TpmError),

    /// Importable key is missing its encrypted seed (`secret`).
    #[error("missing secret")]
    MissingSecret,

    /// Decoding PEM encoded data failed.
    #[error("PEM")]
    Pem(#[from] pem::PemError),

    /// A loadable key carries a `secret`, which the format forbids.
    #[error("unexpected secret")]
    UnexpectedSecret,

    /// A parameterless policy command has a nonempty body.
    #[error("unexpected policy body for {0}")]
    UnexpectedPolicyBody(tpm2_protocol::data::TpmCc),

    /// Unmarshaling a TPM protocol encoded object failed.
    #[error("unmarshal")]
    Unmarshal(#[source] tpm2_protocol::TpmError),
}
