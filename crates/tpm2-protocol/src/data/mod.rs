// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

mod r#enum;
mod tpma;
mod tpmi;
mod tpms;
mod tpmt;
mod tpmu;

pub use self::{r#enum::*, tpma::*, tpmi::*, tpms::*, tpmt::*, tpmu::*};

use crate::{
    TpmMarshal, TpmResult, TpmSized, TpmUnmarshal, TpmWriter,
    basic::{TpmBuffer, TpmUint16},
    constant::{
        MAX_BUFFER_SIZE, MAX_DATA_SIZE, MAX_DIGEST_SIZE, MAX_ECC_KEY_BYTES, MAX_EVENT_SIZE,
        MAX_KEM_CIPHERTEXT_SIZE, MAX_NV_BUFFER_SIZE, MAX_PRIVATE_SIZE, MAX_RSA_KEY_BYTES,
        MAX_SENSITIVE_DATA, MAX_SHARED_SECRET_SIZE, MAX_SIGNATURE_CTX_SIZE,
        MAX_SIGNATURE_HINT_SIZE, MAX_SYM_KEY_BYTES, TPM_MAX_COMMAND_SIZE,
    },
    tpm2b, tpm2b_struct, tpml,
};
use core::fmt::Debug;

tpm2b!(
    /// A size-prefixed byte buffer that holds up to a full command (`TPM2B`).
    Tpm2b,
    { TPM_MAX_COMMAND_SIZE }
);
tpm2b!(
    /// An authorization value (`TPM2B_AUTH`).
    Tpm2bAuth,
    MAX_DIGEST_SIZE
);
tpm2b!(
    /// A digest (`TPM2B_DIGEST`).
    Tpm2bDigest,
    MAX_DIGEST_SIZE
);
tpm2b!(
    /// An ECC coordinate or scalar (`TPM2B_ECC_PARAMETER`).
    Tpm2bEccParameter,
    MAX_ECC_KEY_BYTES
);
tpm2b!(
    /// An encrypted seed or secret (`TPM2B_ENCRYPTED_SECRET`).
    Tpm2bEncryptedSecret,
    MAX_RSA_KEY_BYTES
);
tpm2b!(
    /// Event data for `TPM2_PCR_Event` (`TPM2B_EVENT`).
    Tpm2bEvent,
    MAX_EVENT_SIZE
);
tpm2b!(
    /// A scheme-specific KEM ciphertext (`TPM2B_KEM_CIPHERTEXT`).
    Tpm2bKemCiphertext,
    MAX_KEM_CIPHERTEXT_SIZE
);
tpm2b!(
    /// Data for a command that takes a large buffer (`TPM2B_MAX_BUFFER`).
    Tpm2bMaxBuffer,
    MAX_BUFFER_SIZE
);
tpm2b!(
    /// Data read from or written to an NV index (`TPM2B_MAX_NV_BUFFER`).
    Tpm2bMaxNvBuffer,
    MAX_NV_BUFFER_SIZE
);
tpm2b!(
    /// An object or NV index Name: a hash algorithm and a digest, or a
    /// handle (`TPM2B_NAME`).
    Tpm2bName,
    { MAX_DIGEST_SIZE + 2 }
);
tpm2b!(
    /// A session nonce (`TPM2B_NONCE`).
    Tpm2bNonce,
    MAX_DIGEST_SIZE
);
tpm2b!(
    /// An operand for `TPM2_PolicyNV` and `TPM2_PolicyCounterTimer`
    /// (`TPM2B_OPERAND`).
    Tpm2bOperand,
    MAX_DIGEST_SIZE
);
tpm2b!(
    /// An encrypted and integrity-protected sensitive area (`TPM2B_PRIVATE`).
    Tpm2bPrivate,
    MAX_PRIVATE_SIZE
);
tpm2b!(
    /// An RSA prime factor (`TPM2B_PRIVATE_KEY_RSA`).
    Tpm2bPrivateKeyRsa,
    { MAX_RSA_KEY_BYTES / 2 }
);
tpm2b!(
    /// An RSA modulus, ciphertext or signature (`TPM2B_PUBLIC_KEY_RSA`).
    Tpm2bPublicKeyRsa,
    MAX_RSA_KEY_BYTES
);
tpm2b!(
    /// Sealed data or a keyed-hash key (`TPM2B_SENSITIVE_DATA`).
    Tpm2bSensitiveData,
    MAX_SENSITIVE_DATA
);
tpm2b!(
    /// Scheme-specific signing or verification context (`TPM2B_SIGNATURE_CTX`).
    Tpm2bSignatureCtx,
    MAX_SIGNATURE_CTX_SIZE
);
tpm2b!(
    /// Encoded `EdDSA` R value, empty for other schemes (`TPM2B_SIGNATURE_HINT`).
    Tpm2bSignatureHint,
    MAX_SIGNATURE_HINT_SIZE
);
tpm2b!(
    /// A symmetric key (`TPM2B_SYM_KEY`).
    Tpm2bSymKey,
    MAX_SYM_KEY_BYTES
);
tpm2b!(
    /// Caller-supplied qualifying data, at most a `TPMT_HA` (`TPM2B_DATA`).
    Tpm2bData,
    MAX_DATA_SIZE
);
tpm2b!(
    /// A policy ticket timeout (`TPM2B_TIMEOUT`).
    Tpm2bTimeout,
    8
);
tpm2b!(
    /// A symmetric initialization vector (`TPM2B_IV`).
    Tpm2bIv,
    16
);
tpm2b!(
    /// A credential blob for `TPM2_ActivateCredential` (`TPM2B_ID_OBJECT`).
    Tpm2bIdObject,
    { 2 * (MAX_DIGEST_SIZE + 2) }
);

/// A KEM shared secret (`TPM2B_SHARED_SECRET`). Debug output omits its bytes.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Tpm2bSharedSecret(TpmBuffer<MAX_SHARED_SECRET_SIZE>);

impl Debug for Tpm2bSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Tpm2bSharedSecret([redacted])")
    }
}

impl AsRef<[u8]> for Tpm2bSharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Tpm2bSharedSecret {
    type Error = crate::TpmError;

    fn try_from(bytes: &[u8]) -> TpmResult<Self> {
        TpmBuffer::try_from(bytes).map(Self)
    }
}

impl TpmSized for Tpm2bSharedSecret {
    const SIZE: usize = TpmBuffer::<MAX_SHARED_SECRET_SIZE>::SIZE;

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl TpmMarshal for Tpm2bSharedSecret {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        self.0.marshal(writer)
    }
}

impl<'a> crate::TpmField<'a> for Tpm2bSharedSecret {
    type View = &'a crate::basic::Tpm2b<MAX_SHARED_SECRET_SIZE>;

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        crate::basic::Tpm2b::cast_prefix(buf)
    }
}

impl TpmUnmarshal for Tpm2bSharedSecret {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (secret, rest) = TpmBuffer::unmarshal(buffer)?;
        Ok((Self(secret), rest))
    }
}

tpm2b_struct! {
    /// A size-prefixed public area (`TPM2B_PUBLIC`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: Tpm2bPublicWire,
    Tpm2bPublic,
    TpmtPublic
}

/// A public area template for `TPM2_CreateLoaded` (`TPM2B_TEMPLATE`).
pub type Tpm2bTemplate = Tpm2bPublic;

tpm2b_struct! {
    /// A size-prefixed sensitive area for object creation
    /// (`TPM2B_SENSITIVE_CREATE`). Debug output omits its bytes.
    #[derive(PartialEq, Eq, Clone, Default)]
    wire: Tpm2bSensitiveCreateWire,
    Tpm2bSensitiveCreate,
    TpmsSensitiveCreate
}

impl Debug for Tpm2bSensitiveCreate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Tpm2bSensitiveCreate([redacted])")
    }
}

tpm2b_struct! {
    /// A size-prefixed unencrypted sensitive area (`TPM2B_SENSITIVE`). Debug
    /// output omits its bytes.
    #[derive(PartialEq, Eq, Clone)]
    wire: Tpm2bSensitiveWire,
    Tpm2bSensitive,
    TpmtSensitive
}

impl Debug for Tpm2bSensitive {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Tpm2bSensitive([redacted])")
    }
}

// LoadExternal encodes a public-only object with a zero-sized inPrivate.
impl TpmSized for Option<Tpm2bSensitive> {
    const SIZE: usize = Tpm2bSensitive::SIZE;

    fn len(&self) -> usize {
        self.as_ref().map_or(TpmUint16::SIZE, TpmSized::len)
    }
}

impl TpmMarshal for Option<Tpm2bSensitive> {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Some(private) => private.marshal(writer),
            None => TpmUint16::new(0).marshal(writer),
        }
    }
}

impl TpmUnmarshal for Option<Tpm2bSensitive> {
    fn unmarshal(buf: &[u8]) -> TpmResult<(Self, &[u8])> {
        if let Some(rest) = buf.strip_prefix(&[0, 0]) {
            return Ok((None, rest));
        }
        let (private, rest) = Tpm2bSensitive::unmarshal(buf)?;
        Ok((Some(private), rest))
    }
}

tpm2b_struct! {
    /// A size-prefixed creation data structure (`TPM2B_CREATION_DATA`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: Tpm2bCreationDataWire,
    Tpm2bCreationData,
    TpmsCreationData
}

tpm2b_struct! {
    /// A size-prefixed attestation structure (`TPM2B_ATTEST`).
    #[derive(Debug, PartialEq, Eq, Clone)]
    wire: Tpm2bAttestWire,
    Tpm2bAttest,
    TpmsAttest
}

tpm2b_struct! {
    /// A size-prefixed NV index public area (`TPM2B_NV_PUBLIC`).
    #[derive(Debug, PartialEq, Eq, Clone)]
    wire: Tpm2bNvPublicWire,
    Tpm2bNvPublic,
    TpmsNvPublic
}

tpm2b_struct! {
    /// A size-prefixed ECC point (`TPM2B_ECC_POINT`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    wire: Tpm2bEccPointWire,
    Tpm2bEccPoint,
    TpmsEccPoint
}

tpm2b_struct! {
    /// A size-prefixed NV index public area of any handle type
    /// (`TPM2B_NV_PUBLIC_2`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    wire: Tpm2bNvPublic2Wire,
    Tpm2bNvPublic2,
    TpmtNvPublic2
}

tpml!(
    /// Attached component capabilities (`TPML_AC_CAPABILITIES`).
    TpmlAcCapabilities,
    TpmsAcOutput,
    64
);
tpml!(
    /// Algorithm properties (`TPML_ALG_PROPERTY`).
    TpmlAlgProperty,
    TpmsAlgProperty,
    64
);
tpml!(
    /// Algorithm identifiers (`TPML_ALG`).
    TpmlAlg,
    TpmAlgId,
    64
);
tpml!(
    /// Command codes (`TPML_CC`).
    TpmlCc,
    TpmCc,
    256
);
tpml!(
    /// Command attributes (`TPML_CCA`).
    TpmlCca,
    TpmaCc,
    256
);
tpml!(
    /// Digests (`TPML_DIGEST`).
    TpmlDigest,
    Tpm2bDigest,
    8
);
tpml!(
    /// Digests tagged with their hash algorithms (`TPML_DIGEST_VALUES`).
    TpmlDigestValues,
    TpmtHa,
    8
);
tpml!(
    /// Handles (`TPML_HANDLE`).
    TpmlHandle,
    crate::basic::TpmUint32,
    128
);
tpml!(
    /// PCR selections, one per bank (`TPML_PCR_SELECTION`).
    TpmlPcrSelection,
    TpmsPcrSelection,
    8
);
tpml!(
    /// ECC curves (`TPML_ECC_CURVE`).
    TpmlEccCurve,
    TpmEccCurve,
    64
);
tpml!(
    /// TPM properties (`TPML_TAGGED_TPM_PROPERTY`).
    TpmlTaggedTpmProperty,
    TpmsTaggedProperty,
    64
);
tpml!(
    /// Policy digests of permanent handles (`TPML_TAGGED_POLICY`).
    TpmlTaggedPolicy,
    TpmsTaggedPolicy,
    8
);
tpml!(
    /// Authenticated countdown timer states (`TPML_ACT_DATA`).
    TpmlActData,
    TpmsActData,
    8
);
