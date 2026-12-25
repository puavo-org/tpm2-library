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
        $view:ident, $union:ident, $tag_ty:ty {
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

impl TpmSized for TpmuAsymScheme {
    const SIZE: usize = TpmsSchemeEcdaa::SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Hash(s) => s.len(),
            Self::Ecdaa(s) => s.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuAsymScheme {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Hash(s) => s.marshal(writer),
            Self::Ecdaa(s) => s.marshal(writer),
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuAsymSchemeView, TpmuAsymScheme, TpmAlgId {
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

impl TpmSized for TpmuCapabilities {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Algs(algs) => algs.len(),
            Self::Handles(handles) => handles.len(),
            Self::Pcrs(pcrs) => pcrs.len(),
            Self::Commands(cmds) => cmds.len(),
            Self::PpCommands(cmds) | Self::AuditCommands(cmds) => cmds.len(),
            Self::TpmProperties(props) => props.len(),
            Self::EccCurves(curves) => curves.len(),
            Self::AuthPolicies(policies) => policies.len(),
            Self::Act(act) => act.len(),
        }
    }
}

impl TpmMarshal for TpmuCapabilities {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Algs(algs) => algs.marshal(writer),
            Self::Handles(handles) => handles.marshal(writer),
            Self::Pcrs(pcrs) => pcrs.marshal(writer),
            Self::Commands(cmds) => cmds.marshal(writer),
            Self::PpCommands(cmds) | Self::AuditCommands(cmds) => cmds.marshal(writer),
            Self::TpmProperties(props) => props.marshal(writer),
            Self::EccCurves(curves) => curves.marshal(writer),
            Self::AuthPolicies(policies) => policies.marshal(writer),
            Self::Act(act) => act.marshal(writer),
        }
    }
}

tpmu_view!(TpmuCapabilitiesView, TpmuCapabilities, TpmCap {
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

/// Returns the digest size in bytes for a hash algorithm selector.
pub(super) fn digest_size(tag: TpmAlgId) -> Option<usize> {
    match tag {
        TpmAlgId::Sha1 => Some(20),
        TpmAlgId::Sha256_192 | TpmAlgId::Shake256_192 => Some(24),
        TpmAlgId::Sha256 | TpmAlgId::Sm3_256 | TpmAlgId::Sha3_256 | TpmAlgId::Shake256_256 => {
            Some(32)
        }
        TpmAlgId::Sha384 | TpmAlgId::Sha3_384 => Some(48),
        TpmAlgId::Sha512 | TpmAlgId::Sha3_512 | TpmAlgId::Shake256_512 => Some(64),
        _ => None,
    }
}

impl TpmuHa {
    /// Returns `true` when the union payload matches the digest algorithm and
    /// digest size selected by `tag`.
    #[must_use]
    pub fn matches_tag(&self, tag: TpmAlgId) -> bool {
        match (self, tag) {
            (Self::Null, TpmAlgId::Null) => true,
            (Self::Digest(digest), tag) => {
                digest_size(tag).is_some_and(|size| digest.deref().len() == size)
            }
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
        let Some(digest_size) = digest_size(tag) else {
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

impl TpmSized for TpmuPublicId {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::KeyedHash(data) => data.len(),
            Self::SymCipher(data) => data.len(),
            Self::Rsa(data) => data.len(),
            Self::Ecc(point) => point.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuPublicId {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::KeyedHash(data) => data.marshal(writer),
            Self::SymCipher(data) => data.marshal(writer),
            Self::Rsa(data) => data.marshal(writer),
            Self::Ecc(point) => point.marshal(writer),
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuPublicIdView, TpmuPublicId, TpmAlgId {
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

impl TpmSized for TpmuPublicParms {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::KeyedHash(d) => d.len(),
            Self::SymCipher(d) => d.len(),
            Self::Rsa(d) => d.len(),
            Self::Ecc(d) => d.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuPublicParms {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::KeyedHash(d) => d.marshal(writer),
            Self::SymCipher(d) => d.marshal(writer),
            Self::Rsa(d) => d.marshal(writer),
            Self::Ecc(d) => d.marshal(writer),
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuPublicParmsView, TpmuPublicParms, TpmAlgId {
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

impl TpmSized for TpmuSensitiveComposite {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Ecc(val) => val.len(),
            Self::Sym(val) => val.len(),
            Self::Rsa(val) | Self::Bits(val) => val.len(),
        }
    }
}

impl TpmMarshal for TpmuSensitiveComposite {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Ecc(val) => val.marshal(writer),
            Self::Sym(val) => val.marshal(writer),
            Self::Rsa(val) | Self::Bits(val) => val.marshal(writer),
        }
    }
}

tpmu_view!(TpmuSensitiveCompositeView, TpmuSensitiveComposite, TpmAlgId {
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

impl TpmSized for TpmuSymKeyBits {
    const SIZE: usize = core::mem::size_of::<TpmUint16>();
    fn len(&self) -> usize {
        match self {
            Self::Aes(val) | Self::Sm4(val) | Self::Camellia(val) => val.len(),
            Self::Xor(val) => val.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuSymKeyBits {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Aes(val) | Self::Sm4(val) | Self::Camellia(val) => val.marshal(writer),
            Self::Xor(val) => val.marshal(writer),
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuSymKeyBitsView, TpmuSymKeyBits, TpmAlgId {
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

impl TpmSized for TpmuSymMode {
    const SIZE: usize = core::mem::size_of::<TpmUint16>();
    fn len(&self) -> usize {
        match self {
            Self::Aes(val) | Self::Sm4(val) | Self::Camellia(val) | Self::Xor(val) => val.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuSymMode {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Aes(val) | Self::Sm4(val) | Self::Camellia(val) | Self::Xor(val) => {
                val.marshal(writer)
            }
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuSymModeView, TpmuSymMode, TpmAlgId {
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

impl TpmSized for TpmuSignature {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Rsassa(s) | Self::Rsapss(s) => s.len(),
            Self::Ecdsa(s) | Self::Ecdaa(s) | Self::Sm2(s) | Self::Ecschnorr(s) => s.len(),
            Self::Hmac(s) => s.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuSignature {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Rsassa(s) | Self::Rsapss(s) => s.marshal(writer),
            Self::Ecdsa(s) | Self::Ecdaa(s) | Self::Sm2(s) | Self::Ecschnorr(s) => {
                s.marshal(writer)
            }
            Self::Hmac(s) => s.marshal(writer),
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuSignatureView, TpmuSignature, TpmAlgId {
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

impl TpmSized for TpmuAttest {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Certify(i) => i.len(),
            Self::Creation(i) => i.len(),
            Self::Quote(i) => i.len(),
            Self::CommandAudit(i) => i.len(),
            Self::SessionAudit(i) => i.len(),
            Self::Time(i) => i.len(),
            Self::Nv(i) => i.len(),
            Self::NvDigest(i) => i.len(),
        }
    }
}

impl TpmMarshal for TpmuAttest {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Certify(i) => i.marshal(writer),
            Self::Creation(i) => i.marshal(writer),
            Self::Quote(i) => i.marshal(writer),
            Self::CommandAudit(i) => i.marshal(writer),
            Self::SessionAudit(i) => i.marshal(writer),
            Self::Time(i) => i.marshal(writer),
            Self::Nv(i) => i.marshal(writer),
            Self::NvDigest(i) => i.marshal(writer),
        }
    }
}

tpmu_view!(TpmuAttestView, TpmuAttest, TpmSt {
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

impl TpmSized for TpmuKeyedhashScheme {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Hmac(s) => s.len(),
            Self::Xor(s) => s.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuKeyedhashScheme {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Hmac(s) => s.marshal(writer),
            Self::Xor(s) => s.marshal(writer),
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuKeyedhashSchemeView, TpmuKeyedhashScheme, TpmAlgId {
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

impl TpmSized for TpmuSigScheme {
    const SIZE: usize = TpmsSchemeEcdaa::SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Hash(s) | Self::Hmac(s) => s.len(),
            Self::Ecdaa(s) => s.len(),
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuSigScheme {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Hash(s) | Self::Hmac(s) => s.marshal(writer),
            Self::Ecdaa(s) => s.marshal(writer),
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuSigSchemeView, TpmuSigScheme, TpmAlgId {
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

#[allow(clippy::match_same_arms)]
impl TpmSized for TpmuNvPublic2 {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::NvIndex(s) => s.len(),
            Self::ExternalNv(s) => s.len(),
            Self::PermanentNv(s) => s.len(),
        }
    }
}

impl TpmMarshal for TpmuNvPublic2 {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::ExternalNv(s) => s.marshal(writer),
            Self::NvIndex(s) | Self::PermanentNv(s) => s.marshal(writer),
        }
    }
}

tpmu_view!(TpmuNvPublic2View, TpmuNvPublic2, TpmHt {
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

impl TpmSized for TpmuKdfScheme {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        match self {
            Self::Mgf1(s) | Self::Kdf1Sp800_56a(s) | Self::Kdf2(s) | Self::Kdf1Sp800_108(s) => {
                s.len()
            }
            Self::Null => 0,
        }
    }
}

impl TpmMarshal for TpmuKdfScheme {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        match self {
            Self::Mgf1(s) | Self::Kdf1Sp800_56a(s) | Self::Kdf2(s) | Self::Kdf1Sp800_108(s) => {
                s.marshal(writer)
            }
            Self::Null => Ok(()),
        }
    }
}

tpmu_view!(TpmuKdfSchemeView, TpmuKdfScheme, TpmAlgId {
    Mgf1(TpmsSchemeHash): TpmAlgId::Mgf1;
    Kdf1Sp800_56a(TpmsSchemeHash): TpmAlgId::Kdf1Sp800_56A;
    Kdf2(TpmsSchemeHash): TpmAlgId::Kdf2;
    Kdf1Sp800_108(TpmsSchemeHash): TpmAlgId::Kdf1Sp800_108;
    @null Null: TpmAlgId::Null;
});
