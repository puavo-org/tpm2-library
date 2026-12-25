// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    TpmError, TpmMarshal, TpmResult, TpmSized, TpmUnmarshalTagged, TpmWriter,
    basic::{TpmBuffer, TpmUint16},
    constant::{MAX_DIGEST_SIZE, TPM_MAX_COMMAND_SIZE},
    data::{
        Tpm2bDigest, Tpm2bEccParameter, Tpm2bPublicKeyRsa, Tpm2bSensitiveData, Tpm2bSymKey,
        TpmAlgId, TpmCap, TpmHt, TpmSt, TpmlActData, TpmlAlgProperty, TpmlCc, TpmlCca,
        TpmlEccCurve, TpmlHandle, TpmlPcrSelection, TpmlTaggedPolicy, TpmlTaggedTpmProperty,
        TpmsCertifyInfo, TpmsCommandAuditInfo, TpmsCreationInfo, TpmsEccParms, TpmsEccPoint,
        TpmsKeyedhashParms, TpmsNvCertifyInfo, TpmsNvDigestCertifyInfo, TpmsNvPublic,
        TpmsNvPublicExpAttr, TpmsQuoteInfo, TpmsRsaParms, TpmsSchemeEcdaa, TpmsSchemeHash,
        TpmsSchemeHmac, TpmsSchemeXor, TpmsSessionAuditInfo, TpmsSignatureEcc, TpmsSignatureRsa,
        TpmsSymcipherParms, TpmsTimeAttestInfo, TpmtHa,
    },
};
use core::ops::Deref;

macro_rules! tpmu_view {
    (
        $view:ident, $union:ident, $size:expr, $tag_ty:ty {
            $(
                $variant:ident($field_ty:ty): $($tag:path)|+;
            )*
            $(
                @null $null_variant:ident: $($null_tag:path)|+;
            )?
        }
    ) => {
        #[doc = concat!("A borrowed view of [`", stringify!($union), "`].")]
        pub enum $view<'a>
        where
            $($field_ty: crate::TpmField<'a>,)*
        {
            $(
                #[doc = concat!("A borrowed [`", stringify!($union), "::", stringify!($variant), "`].")]
                $variant(<$field_ty as crate::TpmField<'a>>::View),
            )*
            $(
                /// No payload.
                $null_variant,
            )?
        }

        impl $union {
            /// Casts a tag-selected union payload into a borrowed view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `tag` does not select a valid variant or
            /// `buf` does not start with a valid selected payload.
            pub fn cast_tagged<'a>(
                tag: $tag_ty,
                buf: &'a [u8],
            ) -> TpmResult<($view<'a>, &'a [u8])>
            where
                $($field_ty: crate::TpmField<'a>,)*
            {
                <Self as crate::TpmTaggedField<'a, $tag_ty>>::cast_tagged_prefix_field(tag, buf)
            }

            /// Returns `true` when the union payload is the variant selected
            /// by `tag`.
            #[must_use]
            pub fn matches_tag(&self, tag: $tag_ty) -> bool {
                #[allow(unreachable_patterns)]
                match (self, tag) {
                    $(
                        (Self::$variant(_), $($tag)|+) => true,
                    )*
                    $(
                        (Self::$null_variant, $($null_tag)|+) => true,
                    )?
                    _ => false,
                }
            }
        }

        impl<'a> crate::TpmTaggedField<'a, $tag_ty> for $union
        where
            $($field_ty: crate::TpmField<'a>,)*
        {
            type View = $view<'a>;

            fn cast_tagged_prefix_field(
                tag: $tag_ty,
                buf: &'a [u8],
            ) -> TpmResult<(Self::View, &'a [u8])> {
                #[allow(unreachable_patterns)]
                match tag {
                    $(
                        $($tag)|+ => {
                            let (value, buf) = <$field_ty as crate::TpmField>::cast_prefix_field(buf)?;
                            Ok(($view::$variant(value), buf))
                        }
                    )*
                    $(
                        $($null_tag)|+ => Ok(($view::$null_variant, buf)),
                    )?
                    _ => Err(TpmError::VariantNotAvailable { offset: 0, value: u64::from(tag.value()) }),
                }
            }
        }

        impl crate::TpmUnmarshalTagged<$tag_ty> for $union
        where
            $($field_ty: crate::TpmUnmarshal,)*
        {
            fn unmarshal_tagged(tag: $tag_ty, buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
                #[allow(unreachable_patterns)]
                match tag {
                    $(
                        $($tag)|+ => {
                            let (value, buffer) = <$field_ty as crate::TpmUnmarshal>::unmarshal(buffer)?;
                            Ok((Self::$variant(value), buffer))
                        }
                    )*
                    $(
                        $($null_tag)|+ => Ok((Self::$null_variant, buffer)),
                    )?
                    _ => Err(TpmError::VariantNotAvailable { offset: 0, value: u64::from(tag.value()) }),
                }
            }
        }

        #[allow(clippy::match_same_arms)]
        impl crate::TpmSized for $union {
            const SIZE: usize = $size;

            fn len(&self) -> usize {
                match self {
                    $(
                        Self::$variant(value) => value.len(),
                    )*
                    $(
                        Self::$null_variant => 0,
                    )?
                }
            }
        }

        #[allow(clippy::match_same_arms)]
        impl crate::TpmMarshal for $union {
            fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
                match self {
                    $(
                        Self::$variant(value) => value.marshal(writer),
                    )*
                    $(
                        Self::$null_variant => Ok(()),
                    )?
                }
            }
        }
    };
}

/// Parameters of an asymmetric scheme (`TPMU_ASYM_SCHEME`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum TpmuAsymScheme {
    /// A scheme parameterized by a hash algorithm.
    Hash(TpmsSchemeHash),
    /// The hash algorithm and commit counter for ECDAA.
    Ecdaa(TpmsSchemeEcdaa),
    /// No parameters, for `TPM_ALG_RSAES` and `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuAsymSchemeView, TpmuAsymScheme, TpmsSchemeEcdaa::SIZE, TpmAlgId {
    Hash(TpmsSchemeHash): TpmAlgId::Rsassa | TpmAlgId::Rsapss | TpmAlgId::Ecdsa
        | TpmAlgId::Sm2 | TpmAlgId::Ecschnorr | TpmAlgId::Oaep | TpmAlgId::Ecdh | TpmAlgId::Ecmqv;
    Ecdaa(TpmsSchemeEcdaa): TpmAlgId::Ecdaa;
    @null Null: TpmAlgId::Rsaes|TpmAlgId::Null;
});

/// Values returned by `TPM2_GetCapability` (`TPMU_CAPABILITIES`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum TpmuCapabilities {
    /// Implemented algorithms.
    Algs(TpmlAlgProperty),
    /// Handles of a handle type.
    Handles(TpmlHandle),
    /// Allocated PCR banks.
    Pcrs(TpmlPcrSelection),
    /// Implemented commands.
    Commands(TpmlCca),
    /// Commands that require physical presence.
    PpCommands(TpmlCc),
    /// Audited commands.
    AuditCommands(TpmlCc),
    /// TPM properties.
    TpmProperties(TpmlTaggedTpmProperty),
    /// Implemented ECC curves.
    EccCurves(TpmlEccCurve),
    /// Policies of permanent handles.
    AuthPolicies(TpmlTaggedPolicy),
    /// Authenticated countdown timers.
    Act(TpmlActData),
}

tpmu_view!(TpmuCapabilitiesView, TpmuCapabilities, TPM_MAX_COMMAND_SIZE, TpmCap {
    Algs(TpmlAlgProperty): TpmCap::Algs;
    Handles(TpmlHandle): TpmCap::Handles;
    Pcrs(TpmlPcrSelection): TpmCap::Pcrs;
    Commands(TpmlCca): TpmCap::Commands;
    PpCommands(TpmlCc): TpmCap::PpCommands;
    AuditCommands(TpmlCc): TpmCap::AuditCommands;
    TpmProperties(TpmlTaggedTpmProperty): TpmCap::TpmProperties;
    EccCurves(TpmlEccCurve): TpmCap::EccCurves;
    AuthPolicies(TpmlTaggedPolicy): TpmCap::AuthPolicies;
    Act(TpmlActData): TpmCap::Act;
});

/// A digest whose size follows from its hash algorithm (`TPMU_HA`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum TpmuHa {
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
    /// The digest.
    Digest(TpmBuffer<MAX_DIGEST_SIZE>),
}

impl TpmMarshal for TpmuHa {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Null => Ok(()),
            Self::Digest(d) => writer.write_bytes(d),
        }
    }
}

impl TpmSized for TpmuHa {
    const SIZE: usize = MAX_DIGEST_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Null => 0,
            Self::Digest(d) => d.deref().len(),
        }
    }
}

/// A borrowed view of [`TpmuHa`].
pub enum TpmuHaView<'a> {
    /// No payload, selected by `TPM_ALG_NULL`.
    Null,
    /// The digest.
    Digest(&'a [u8]),
}

impl TpmuHa {
    /// Returns `true` when the union payload matches the digest algorithm and
    /// digest size selected by `tag`.
    #[must_use]
    pub fn matches_tag(&self, tag: TpmAlgId) -> bool {
        match (self, tag) {
            (Self::Null, TpmAlgId::Null) => true,
            (Self::Digest(digest), tag) => tag
                .digest_size()
                .is_some_and(|size| digest.deref().len() == size),
            _ => false,
        }
    }

    /// Casts a tag-selected digest payload into a borrowed view.
    ///
    /// # Errors
    ///
    /// Returns `Err(TpmError)` when `tag` is not a digest algorithm or `buf` is
    /// too short for the selected digest size.
    pub fn cast_tagged<'a>(tag: TpmAlgId, buf: &'a [u8]) -> TpmResult<(TpmuHaView<'a>, &'a [u8])> {
        <Self as crate::TpmTaggedField<'a, TpmAlgId>>::cast_tagged_prefix_field(tag, buf)
    }
}

impl<'a> crate::TpmTaggedField<'a, TpmAlgId> for TpmuHa {
    type View = TpmuHaView<'a>;

    fn cast_tagged_prefix_field(tag: TpmAlgId, buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        let Some(digest_size) = tag.digest_size() else {
            if tag == TpmAlgId::Null {
                return Ok((TpmuHaView::Null, buf));
            }

            return Err(TpmError::VariantNotAvailable {
                offset: 0,
                value: u64::from(tag.value()),
            });
        };

        if buf.len() < digest_size {
            return Err(TpmError::UnexpectedEnd {
                offset: 0,
                needed: digest_size,
                available: buf.len(),
            });
        }

        let (digest, buf) = buf.split_at(digest_size);
        Ok((TpmuHaView::Digest(digest), buf))
    }
}

impl TpmUnmarshalTagged<TpmAlgId> for TpmuHa {
    fn unmarshal_tagged(tag: TpmAlgId, buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (view, buffer) = Self::cast_tagged(tag, buffer)?;
        let value = match view {
            TpmuHaView::Null => Self::Null,
            TpmuHaView::Digest(digest) => Self::Digest(TpmBuffer::try_from(digest)?),
        };
        Ok((value, buffer))
    }
}

impl Deref for TpmuHa {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Null => &[],
            Self::Digest(d) => d,
        }
    }
}

/// The unique identifier of an object (`TPMU_PUBLIC_ID`).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub enum TpmuPublicId {
    /// The digest that identifies a keyed-hash object.
    KeyedHash(Tpm2bDigest),
    /// The digest that identifies a symmetric cipher object.
    SymCipher(Tpm2bSymKey),
    /// The RSA modulus.
    Rsa(Tpm2bPublicKeyRsa),
    /// The ECC public point.
    Ecc(TpmsEccPoint),
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuPublicIdView, TpmuPublicId, TPM_MAX_COMMAND_SIZE, TpmAlgId {
    KeyedHash(Tpm2bDigest): TpmAlgId::KeyedHash;
    SymCipher(Tpm2bSymKey): TpmAlgId::SymCipher;
    Rsa(Tpm2bPublicKeyRsa): TpmAlgId::Rsa;
    Ecc(TpmsEccPoint): TpmAlgId::Ecc;
    @null Null: TpmAlgId::Null;
});

/// Public parameters selected by object type (`TPMU_PUBLIC_PARMS`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum TpmuPublicParms {
    /// Keyed-hash parameters.
    KeyedHash(TpmsKeyedhashParms),
    /// Symmetric cipher parameters.
    SymCipher(TpmsSymcipherParms),
    /// RSA parameters.
    Rsa(TpmsRsaParms),
    /// ECC parameters.
    Ecc(TpmsEccParms),
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuPublicParmsView, TpmuPublicParms, TPM_MAX_COMMAND_SIZE, TpmAlgId {
    KeyedHash(TpmsKeyedhashParms): TpmAlgId::KeyedHash;
    SymCipher(TpmsSymcipherParms): TpmAlgId::SymCipher;
    Rsa(TpmsRsaParms): TpmAlgId::Rsa;
    Ecc(TpmsEccParms): TpmAlgId::Ecc;
    @null Null: TpmAlgId::Null;
});

/// The secret part of an object (`TPMU_SENSITIVE_COMPOSITE`).
#[allow(clippy::large_enum_variant)]
#[derive(PartialEq, Eq, Clone)]
pub enum TpmuSensitiveComposite {
    /// An RSA prime factor.
    Rsa(crate::data::Tpm2bPrivateKeyRsa),
    /// An ECC private scalar.
    Ecc(Tpm2bEccParameter),
    /// Sealed data or a keyed-hash key.
    Bits(Tpm2bSensitiveData),
    /// A symmetric key.
    Sym(Tpm2bSymKey),
}

impl core::fmt::Debug for TpmuSensitiveComposite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TpmuSensitiveComposite([redacted])")
    }
}

impl Drop for TpmuSensitiveComposite {
    fn drop(&mut self) {
        match self {
            Self::Rsa(value) | Self::Bits(value) => zeroize::Zeroize::zeroize(value),
            Self::Ecc(value) => zeroize::Zeroize::zeroize(value),
            Self::Sym(value) => zeroize::Zeroize::zeroize(value),
        }
    }
}

impl Default for TpmuSensitiveComposite {
    fn default() -> Self {
        Self::Rsa(crate::data::Tpm2bPrivateKeyRsa::default())
    }
}

tpmu_view!(TpmuSensitiveCompositeView, TpmuSensitiveComposite, TPM_MAX_COMMAND_SIZE, TpmAlgId {
    Rsa(crate::data::Tpm2bPrivateKeyRsa): TpmAlgId::Rsa;
    Ecc(Tpm2bEccParameter): TpmAlgId::Ecc;
    Bits(Tpm2bSensitiveData): TpmAlgId::KeyedHash;
    Sym(Tpm2bSymKey): TpmAlgId::SymCipher;
});

/// The key size of a symmetric algorithm (`TPMU_SYM_KEY_BITS`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum TpmuSymKeyBits {
    /// The AES key size in bits.
    Aes(TpmUint16),
    /// The SM4 key size in bits.
    Sm4(TpmUint16),
    /// The Camellia key size in bits.
    Camellia(TpmUint16),
    /// The hash algorithm of XOR obfuscation.
    Xor(TpmAlgId),
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuSymKeyBitsView, TpmuSymKeyBits, core::mem::size_of::<TpmUint16>(), TpmAlgId {
    Aes(TpmUint16): TpmAlgId::Aes;
    Sm4(TpmUint16): TpmAlgId::Sm4;
    Camellia(TpmUint16): TpmAlgId::Camellia;
    Xor(TpmAlgId): TpmAlgId::Xor;
    @null Null: TpmAlgId::Null;
});

/// The block cipher mode of a symmetric algorithm (`TPMU_SYM_MODE`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum TpmuSymMode {
    /// The AES mode.
    Aes(TpmAlgId),
    /// The SM4 mode.
    Sm4(TpmAlgId),
    /// The Camellia mode.
    Camellia(TpmAlgId),
    /// Unused for XOR obfuscation.
    Xor(TpmAlgId),
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuSymModeView, TpmuSymMode, core::mem::size_of::<TpmUint16>(), TpmAlgId {
    Aes(TpmAlgId): TpmAlgId::Aes;
    Sm4(TpmAlgId): TpmAlgId::Sm4;
    Camellia(TpmAlgId): TpmAlgId::Camellia;
    Xor(TpmAlgId): TpmAlgId::Xor;
    @null Null: TpmAlgId::Null;
});

/// Tag-selected verification ticket metadata (`TPMU_TK_VERIFIED_META`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TpmuTkVerifiedMeta {
    /// `TPM2_VerifySignature`, without metadata.
    Verified,
    /// `TPM2_VerifySequenceComplete`, without metadata.
    MessageVerified,
    /// Hash algorithm used for `TPM2_VerifyDigestSignature`.
    DigestVerified(TpmAlgId),
}

impl TpmuTkVerifiedMeta {
    /// Returns the ticket tag that selects this metadata.
    #[must_use]
    pub const fn tag(self) -> TpmSt {
        match self {
            Self::Verified => TpmSt::Verified,
            Self::MessageVerified => TpmSt::MessageVerified,
            Self::DigestVerified(_) => TpmSt::DigestVerified,
        }
    }
}
/// A signature selected by scheme (`TPMU_SIGNATURE`).
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum TpmuSignature {
    /// An RSASSA-PKCS1-v1_5 signature.
    Rsassa(TpmsSignatureRsa),
    /// An RSASSA-PSS signature.
    Rsapss(TpmsSignatureRsa),
    /// An ECDSA signature.
    Ecdsa(TpmsSignatureEcc),
    /// An ECDAA signature.
    Ecdaa(TpmsSignatureEcc),
    /// An SM2 signature.
    Sm2(TpmsSignatureEcc),
    /// An EC-Schnorr signature.
    Ecschnorr(TpmsSignatureEcc),
    /// An HMAC.
    Hmac(TpmtHa),
    /// No payload, selected by `TPM_ALG_NULL`.
    Null,
}

tpmu_view!(TpmuSignatureView, TpmuSignature, TPM_MAX_COMMAND_SIZE, TpmAlgId {
    Rsassa(TpmsSignatureRsa): TpmAlgId::Rsassa;
    Rsapss(TpmsSignatureRsa): TpmAlgId::Rsapss;
    Ecdsa(TpmsSignatureEcc): TpmAlgId::Ecdsa;
    Ecdaa(TpmsSignatureEcc): TpmAlgId::Ecdaa;
    Sm2(TpmsSignatureEcc): TpmAlgId::Sm2;
    Ecschnorr(TpmsSignatureEcc): TpmAlgId::Ecschnorr;
    Hmac(TpmtHa): TpmAlgId::Hmac;
    @null Null: TpmAlgId::Null;
});

/// The attested data selected by attestation type (`TPMU_ATTEST`).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum TpmuAttest {
    /// From `TPM2_Certify`.
    Certify(TpmsCertifyInfo),
    /// From `TPM2_CertifyCreation`.
    Creation(TpmsCreationInfo),
    /// From `TPM2_Quote`.
    Quote(TpmsQuoteInfo),
    /// From `TPM2_GetCommandAuditDigest`.
    CommandAudit(TpmsCommandAuditInfo),
    /// From `TPM2_GetSessionAuditDigest`.
    SessionAudit(TpmsSessionAuditInfo),
    /// From `TPM2_GetTime`.
    Time(TpmsTimeAttestInfo),
    /// From `TPM2_NV_Certify`.
    Nv(TpmsNvCertifyInfo),
    /// From `TPM2_NV_Certify` with an empty range.
    NvDigest(TpmsNvDigestCertifyInfo),
}

tpmu_view!(TpmuAttestView, TpmuAttest, TPM_MAX_COMMAND_SIZE, TpmSt {
    Certify(TpmsCertifyInfo): TpmSt::AttestCertify;
    Creation(TpmsCreationInfo): TpmSt::AttestCreation;
    Quote(TpmsQuoteInfo): TpmSt::AttestQuote;
    CommandAudit(TpmsCommandAuditInfo): TpmSt::AttestCommandAudit;
    SessionAudit(TpmsSessionAuditInfo): TpmSt::AttestSessionAudit;
    Time(TpmsTimeAttestInfo): TpmSt::AttestTime;
    Nv(TpmsNvCertifyInfo): TpmSt::AttestNv;
    NvDigest(TpmsNvDigestCertifyInfo): TpmSt::AttestNvDigest;
});

/// Parameters of a keyed-hash scheme (`TPMU_SCHEME_KEYEDHASH`).
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum TpmuKeyedhashScheme {
    /// HMAC parameters.
    Hmac(TpmsSchemeHash),
    /// XOR obfuscation parameters.
    Xor(TpmsSchemeXor),
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuKeyedhashSchemeView, TpmuKeyedhashScheme, TPM_MAX_COMMAND_SIZE, TpmAlgId {
    Hmac(TpmsSchemeHash): TpmAlgId::Hmac;
    Xor(TpmsSchemeXor): TpmAlgId::Xor;
    @null Null: TpmAlgId::Null;
});

/// Parameters of a signing scheme (`TPMU_SIG_SCHEME`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum TpmuSigScheme {
    /// The hash algorithm of an asymmetric signing scheme.
    Hash(TpmsSchemeHash),
    /// The hash algorithm and commit counter for ECDAA.
    Ecdaa(TpmsSchemeEcdaa),
    /// The hash algorithm of HMAC.
    Hmac(TpmsSchemeHmac),
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuSigSchemeView, TpmuSigScheme, TpmsSchemeEcdaa::SIZE, TpmAlgId {
    Hmac(TpmsSchemeHmac): TpmAlgId::Hmac;
    Hash(TpmsSchemeHash): TpmAlgId::Rsassa | TpmAlgId::Rsapss | TpmAlgId::Ecdsa
        | TpmAlgId::Sm2 | TpmAlgId::Ecschnorr;
    Ecdaa(TpmsSchemeEcdaa): TpmAlgId::Ecdaa;
    @null Null: TpmAlgId::Null;
});

/// The public area of an NV index selected by handle type
/// (`TPMU_NV_PUBLIC_2`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TpmuNvPublic2 {
    /// An ordinary NV index.
    NvIndex(TpmsNvPublic),
    /// An external NV index with extended attributes.
    ExternalNv(TpmsNvPublicExpAttr),
    /// A permanent NV index.
    PermanentNv(TpmsNvPublic),
}

tpmu_view!(TpmuNvPublic2View, TpmuNvPublic2, TPM_MAX_COMMAND_SIZE, TpmHt {
    NvIndex(TpmsNvPublic): TpmHt::NvIndex;
    ExternalNv(TpmsNvPublicExpAttr): TpmHt::ExternalNv;
    PermanentNv(TpmsNvPublic): TpmHt::PermanentNv;
});

/// Parameters of a key derivation function (`TPMU_KDF_SCHEME`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum TpmuKdfScheme {
    /// MGF1 from IEEE 1363a.
    Mgf1(TpmsSchemeHash),
    /// The single-step KDF of NIST SP 800-56A.
    Kdf1Sp800_56a(TpmsSchemeHash),
    /// KDF2 from IEEE 1363a.
    Kdf2(TpmsSchemeHash),
    /// The counter-mode KDF of NIST SP 800-108.
    Kdf1Sp800_108(TpmsSchemeHash),
    /// No payload, selected by `TPM_ALG_NULL`.
    #[default]
    Null,
}

tpmu_view!(TpmuKdfSchemeView, TpmuKdfScheme, TPM_MAX_COMMAND_SIZE, TpmAlgId {
    Mgf1(TpmsSchemeHash): TpmAlgId::Mgf1;
    Kdf1Sp800_56a(TpmsSchemeHash): TpmAlgId::Kdf1Sp800_56A;
    Kdf2(TpmsSchemeHash): TpmAlgId::Kdf2;
    Kdf1Sp800_108(TpmsSchemeHash): TpmAlgId::Kdf1Sp800_108;
    @null Null: TpmAlgId::Null;
});
