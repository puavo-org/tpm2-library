// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use super::{
    Tpm2bAuth, Tpm2bDigest, TpmAlgId, TpmHt, TpmRh, TpmSt, TpmaObject, TpmiRhHierarchy, TpmuHa,
    TpmuKdfScheme, TpmuKeyedhashScheme, TpmuNvPublic2, TpmuPublicId, TpmuPublicParms,
    TpmuSensitiveComposite, TpmuSigScheme, TpmuSymKeyBits, TpmuSymMode, TpmuTkVerifiedMeta,
};
use crate::{
    TpmError, TpmMarshal, TpmResult, TpmSized, TpmUnmarshal, TpmUnmarshalTagged, TpmWriter,
    constant::TPM_MAX_COMMAND_SIZE, tpm_struct,
};

macro_rules! tpm_struct_tagged {
    (
        $(#[$outer:meta])*
        $vis:vis struct $name:ident {
            pub $tag_field:ident: $tag_ty:ty,
            pub $value_field:ident: $value_ty:ty,
        }
    ) => {
        $(#[$outer])*
        $vis struct $name {
            #[doc = concat!("Selects the variant of `", stringify!($value_field), "`.")]
            pub $tag_field: $tag_ty,
            #[doc = concat!("The variant selected by `", stringify!($tag_field), "`.")]
            pub $value_field: $value_ty,
        }

        impl $crate::TpmSized for $name {
            const SIZE: usize = <$tag_ty>::SIZE + <$value_ty>::SIZE;
            fn len(&self) -> usize {
                $crate::TpmSized::len(&self.$tag_field) + $crate::TpmSized::len(&self.$value_field)
            }
        }

        impl $crate::TpmMarshal for $name {
            fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                if !self.$value_field.matches_tag(self.$tag_field) {
                    return Err($crate::TpmError::VariantNotAvailable {
                        offset: writer.len(),
                        value: u64::from(self.$tag_field.value()),
                    });
                }

                $crate::TpmMarshal::marshal(&self.$tag_field, writer)?;
                $crate::TpmMarshal::marshal(&self.$value_field, writer)
            }
        }

        impl<'a> $crate::TpmField<'a> for $name
        where
            $tag_ty: $crate::TpmField<'a, View = $tag_ty>,
            $value_ty: $crate::TpmTaggedField<'a, $tag_ty>,
        {
            type View = (
                $tag_ty,
                <$value_ty as $crate::TpmTaggedField<'a, $tag_ty>>::View,
            );

            fn cast_prefix_field(buf: &'a [u8]) -> $crate::TpmResult<(Self::View, &'a [u8])> {
                let ($tag_field, buf) = <$tag_ty as $crate::TpmField>::cast_prefix_field(buf)?;
                let ($value_field, buf) =
                    <$value_ty as $crate::TpmTaggedField<'a, $tag_ty>>::cast_tagged_prefix_field(
                        $tag_field,
                        buf,
                    )?;

                Ok((($tag_field, $value_field), buf))
            }
        }

        impl $crate::TpmUnmarshal for $name
        where
            $tag_ty: $crate::TpmUnmarshal,
            $value_ty: $crate::TpmUnmarshalTagged<$tag_ty>,
        {
            fn unmarshal(buffer: &[u8]) -> $crate::TpmResult<(Self, &[u8])> {
                let ($tag_field, rest) = <$tag_ty as $crate::TpmUnmarshal>::unmarshal(buffer)?;
                let offset = buffer.len() - rest.len();
                let ($value_field, buffer) =
                    <$value_ty as $crate::TpmUnmarshalTagged<$tag_ty>>::unmarshal_tagged(
                        $tag_field,
                        rest,
                    )
                    .map_err(|e| e.rebase(offset))?;

                Ok((Self { $tag_field, $value_field }, buffer))
            }
        }
    };
}

/// The public area of an object (`TPMT_PUBLIC`).
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct TpmtPublic {
    /// The object type, which selects the variants of `parameters` and
    /// `unique`.
    pub object_type: TpmAlgId,
    /// The Name algorithm.
    pub name_alg: TpmAlgId,
    /// The object attributes.
    pub object_attributes: TpmaObject,
    /// The authorization policy digest.
    pub auth_policy: Tpm2bDigest,
    /// The algorithm-specific public parameters.
    pub parameters: TpmuPublicParms,
    /// The public key, or the digest that makes a symmetric or keyed-hash
    /// object unique.
    pub unique: TpmuPublicId,
}

impl TpmSized for TpmtPublic {
    const SIZE: usize = TPM_MAX_COMMAND_SIZE;
    fn len(&self) -> usize {
        self.object_type.len()
            + self.name_alg.len()
            + self.object_attributes.len()
            + self.auth_policy.len()
            + self.parameters.len()
            + self.unique.len()
    }
}

impl TpmMarshal for TpmtPublic {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        if !self.parameters.matches_tag(self.object_type)
            || !self.unique.matches_tag(self.object_type)
        {
            return Err(TpmError::VariantNotAvailable {
                offset: writer.len(),
                value: u64::from(self.object_type.value()),
            });
        }

        self.object_type.marshal(writer)?;
        self.name_alg.marshal(writer)?;
        self.object_attributes.marshal(writer)?;
        self.auth_policy.marshal(writer)?;
        self.parameters.marshal(writer)?;
        self.unique.marshal(writer)
    }
}

impl TpmUnmarshal for TpmtPublic {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (object_type, buffer) = TpmAlgId::unmarshal(buffer)?;
        let (name_alg, buffer) = TpmAlgId::unmarshal(buffer)?;
        let (object_attributes, buffer) = TpmaObject::unmarshal(buffer)?;
        let (auth_policy, buffer) = Tpm2bDigest::unmarshal(buffer)?;
        let (parameters, buffer) = TpmuPublicParms::unmarshal_tagged(object_type, buffer)?;
        let (unique, buffer) = TpmuPublicId::unmarshal_tagged(object_type, buffer)?;

        Ok((
            Self {
                object_type,
                name_alg,
                object_attributes,
                auth_policy,
                parameters,
                unique,
            },
            buffer,
        ))
    }
}

/// Borrowed view of a [`TpmtPublic`] wire structure.
pub struct TpmtPublicView<'a> {
    /// The object type, which selects the variants of `parameters` and
    /// `unique`.
    pub object_type: TpmAlgId,
    /// The Name algorithm.
    pub name_alg: TpmAlgId,
    /// The object attributes.
    pub object_attributes: TpmaObject,
    /// The authorization policy digest.
    pub auth_policy: <Tpm2bDigest as crate::TpmField<'a>>::View,
    /// The algorithm-specific public parameters.
    pub parameters: <TpmuPublicParms as crate::TpmTaggedField<'a, TpmAlgId>>::View,
    /// The public key, or the digest that makes a symmetric or keyed-hash
    /// object unique.
    pub unique: <TpmuPublicId as crate::TpmTaggedField<'a, TpmAlgId>>::View,
}

impl<'a> crate::TpmField<'a> for TpmtPublic {
    type View = TpmtPublicView<'a>;

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        let (object_type, buf) = <TpmAlgId as crate::TpmField>::cast_prefix_field(buf)?;
        let (name_alg, buf) = <TpmAlgId as crate::TpmField>::cast_prefix_field(buf)?;
        let (object_attributes, buf) = <TpmaObject as crate::TpmField>::cast_prefix_field(buf)?;
        let (auth_policy, buf) = <Tpm2bDigest as crate::TpmField>::cast_prefix_field(buf)?;
        let (parameters, buf) =
            <TpmuPublicParms as crate::TpmTaggedField<'a, TpmAlgId>>::cast_tagged_prefix_field(
                object_type,
                buf,
            )?;
        let (unique, buf) =
            <TpmuPublicId as crate::TpmTaggedField<'a, TpmAlgId>>::cast_tagged_prefix_field(
                object_type,
                buf,
            )?;

        Ok((
            TpmtPublicView {
                object_type,
                name_alg,
                object_attributes,
                auth_policy,
                parameters,
                unique,
            },
            buf,
        ))
    }
}

tpm_struct_tagged! {
    /// Public parameters selected by object type (`TPMT_PUBLIC_PARMS`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtPublicParms {
        pub object_type: TpmAlgId,
        pub parameters: TpmuPublicParms,
    }
}

tpm_struct_tagged! {
    /// A key derivation function (`TPMT_KDF_SCHEME`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtKdfScheme {
        pub scheme: TpmAlgId,
        pub details: TpmuKdfScheme,
    }
}

impl Default for TpmtKdfScheme {
    fn default() -> Self {
        Self {
            scheme: TpmAlgId::Null,
            details: TpmuKdfScheme::Null,
        }
    }
}

tpm_struct_tagged! {
    /// An RSA encryption scheme (`TPMT_RSA_DECRYPT`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtRsaDecrypt {
        pub scheme: TpmAlgId,
        pub details: crate::data::tpmu::TpmuAsymScheme,
    }
}

impl Default for TpmtRsaDecrypt {
    fn default() -> Self {
        Self {
            scheme: TpmAlgId::Null,
            details: crate::data::tpmu::TpmuAsymScheme::default(),
        }
    }
}

/// The sensitive area of an object (`TPMT_SENSITIVE`).
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct TpmtSensitive {
    /// The object type, which selects the variant of `sensitive`.
    pub sensitive_type: TpmAlgId,
    /// The authorization value.
    pub auth_value: Tpm2bAuth,
    /// The seed of a storage key, or the obfuscation value of a key without
    /// children.
    pub seed_value: Tpm2bDigest,
    /// The private key, symmetric key or sealed data.
    pub sensitive: TpmuSensitiveComposite,
}

impl TpmSized for TpmtSensitive {
    const SIZE: usize =
        TpmAlgId::SIZE + Tpm2bAuth::SIZE + Tpm2bDigest::SIZE + TpmuSensitiveComposite::SIZE;
    fn len(&self) -> usize {
        self.sensitive_type.len()
            + self.auth_value.len()
            + self.seed_value.len()
            + self.sensitive.len()
    }
}

impl TpmMarshal for TpmtSensitive {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        if !self.sensitive.matches_tag(self.sensitive_type) {
            return Err(TpmError::VariantNotAvailable {
                offset: writer.len(),
                value: u64::from(self.sensitive_type.value()),
            });
        }

        self.sensitive_type.marshal(writer)?;
        self.auth_value.marshal(writer)?;
        self.seed_value.marshal(writer)?;
        self.sensitive.marshal(writer)
    }
}

impl TpmUnmarshal for TpmtSensitive {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (sensitive_type, buffer) = TpmAlgId::unmarshal(buffer)?;
        let (auth_value, buffer) = Tpm2bAuth::unmarshal(buffer)?;
        let (seed_value, buffer) = Tpm2bDigest::unmarshal(buffer)?;
        let (sensitive, buffer) = TpmuSensitiveComposite::unmarshal_tagged(sensitive_type, buffer)?;

        Ok((
            Self {
                sensitive_type,
                auth_value,
                seed_value,
                sensitive,
            },
            buffer,
        ))
    }
}

/// A symmetric algorithm, key size and mode (`TPMT_SYM_DEF`).
///
/// `key_bits` and `mode` are absent on the wire when `algorithm` is
/// `TPM_ALG_NULL`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct TpmtSymDef {
    /// The symmetric algorithm, which selects the variants of `key_bits` and
    /// `mode`.
    pub algorithm: TpmAlgId,
    /// The key size in bits.
    pub key_bits: TpmuSymKeyBits,
    /// The block cipher mode.
    pub mode: TpmuSymMode,
}

impl TpmSized for TpmtSymDef {
    const SIZE: usize = TpmAlgId::SIZE + TpmuSymKeyBits::SIZE + TpmAlgId::SIZE;
    fn len(&self) -> usize {
        if self.algorithm == TpmAlgId::Null {
            self.algorithm.len()
        } else {
            self.algorithm.len() + self.key_bits.len() + self.mode.len()
        }
    }
}

impl TpmMarshal for TpmtSymDef {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        if self.algorithm != TpmAlgId::Null
            && (!self.key_bits.matches_tag(self.algorithm)
                || !self.mode.matches_tag(self.algorithm))
        {
            return Err(TpmError::VariantNotAvailable {
                offset: writer.len(),
                value: u64::from(self.algorithm.value()),
            });
        }

        self.algorithm.marshal(writer)?;
        if self.algorithm != TpmAlgId::Null {
            self.key_bits.marshal(writer)?;
            self.mode.marshal(writer)?;
        }
        Ok(())
    }
}

impl TpmUnmarshal for TpmtSymDef {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (algorithm, buffer) = TpmAlgId::unmarshal(buffer)?;
        if algorithm == TpmAlgId::Null {
            return Ok((
                Self {
                    algorithm,
                    key_bits: TpmuSymKeyBits::Null,
                    mode: TpmuSymMode::Null,
                },
                buffer,
            ));
        }

        let (key_bits, buffer) = TpmuSymKeyBits::unmarshal_tagged(algorithm, buffer)?;
        let (mode, buffer) = TpmuSymMode::unmarshal_tagged(algorithm, buffer)?;
        Ok((
            Self {
                algorithm,
                key_bits,
                mode,
            },
            buffer,
        ))
    }
}

/// Borrowed view of a [`TpmtSymDef`] wire structure.
pub enum TpmtSymDefView<'a> {
    /// `TPM_ALG_NULL`, without key size or mode.
    Null,
    /// A symmetric algorithm with its key size and mode.
    Value {
        /// The symmetric algorithm.
        algorithm: TpmAlgId,
        /// The key size in bits.
        key_bits: <TpmuSymKeyBits as crate::TpmTaggedField<'a, TpmAlgId>>::View,
        /// The block cipher mode.
        mode: <TpmuSymMode as crate::TpmTaggedField<'a, TpmAlgId>>::View,
    },
}

impl<'a> crate::TpmField<'a> for TpmtSymDef {
    type View = TpmtSymDefView<'a>;

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        let (algorithm, buf) = <TpmAlgId as crate::TpmField>::cast_prefix_field(buf)?;

        if algorithm == TpmAlgId::Null {
            return Ok((TpmtSymDefView::Null, buf));
        }

        let (key_bits, buf) =
            <TpmuSymKeyBits as crate::TpmTaggedField<'a, TpmAlgId>>::cast_tagged_prefix_field(
                algorithm, buf,
            )?;
        let (mode, buf) =
            <TpmuSymMode as crate::TpmTaggedField<'a, TpmAlgId>>::cast_tagged_prefix_field(
                algorithm, buf,
            )?;

        Ok((
            TpmtSymDefView::Value {
                algorithm,
                key_bits,
                mode,
            },
            buf,
        ))
    }
}

/// A symmetric algorithm for a storage key (`TPMT_SYM_DEF_OBJECT`).
pub type TpmtSymDefObject = TpmtSymDef;

tpm_struct_tagged! {
    /// The public area of an NV index of any handle type (`TPMT_NV_PUBLIC_2`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtNvPublic2 {
        pub handle_type: TpmHt,
        pub public_area: TpmuNvPublic2,
    }
}

tpm_struct! {
    /// A ticket proving that the TPM created an object (`TPMT_TK_CREATION`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmtTkCreationWire,
    pub struct TpmtTkCreation {
        /// The ticket type.
        pub tag: TpmSt,
        /// The hierarchy whose proof value keys the ticket HMAC.
        pub hierarchy: TpmRh,
        /// The ticket HMAC.
        pub digest: Tpm2bDigest,
    }
}

/// The hierarchy and metadata of a [`TpmtTkVerified`]. The metadata sets the tag.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct TpmVerifiedHeader {
    hierarchy: TpmiRhHierarchy,
    metadata: TpmuTkVerifiedMeta,
}

impl TpmVerifiedHeader {
    const METADATA_OFFSET: usize = TpmSt::SIZE + TpmiRhHierarchy::SIZE;

    /// Constructs a verification ticket header.
    ///
    /// # Errors
    ///
    /// Rejects non-hierarchy handles and non-hash digest selectors.
    pub fn new(hierarchy: TpmiRhHierarchy, metadata: TpmuTkVerifiedMeta) -> TpmResult<Self> {
        let handle = hierarchy.value();
        let standard = matches!(
            TpmRh::try_from(handle),
            Ok(TpmRh::Owner | TpmRh::Platform | TpmRh::Endorsement | TpmRh::Null)
        );
        let firmware = TpmRh::FwOwner.value()..=TpmRh::FwNull.value();
        let svn = TpmRh::SvnOwnerBase.value()..=TpmRh::SvnNullBase.value() + u32::from(u16::MAX);
        if !standard && !firmware.contains(&handle) && !svn.contains(&handle) {
            return Err(TpmError::VariantNotAvailable {
                offset: TpmSt::SIZE,
                value: handle.into(),
            });
        }
        if let TpmuTkVerifiedMeta::DigestVerified(alg) = metadata
            && super::tpmu::digest_size(alg).is_none()
        {
            return Err(TpmError::VariantNotAvailable {
                offset: Self::METADATA_OFFSET,
                value: alg.value().into(),
            });
        }
        Ok(Self {
            hierarchy,
            metadata,
        })
    }

    /// Returns the hierarchy whose proof keys the ticket HMAC.
    #[must_use]
    pub const fn hierarchy(self) -> TpmiRhHierarchy {
        self.hierarchy
    }

    /// Returns the verification operation and its metadata.
    #[must_use]
    pub const fn metadata(self) -> TpmuTkVerifiedMeta {
        self.metadata
    }
}

impl Default for TpmVerifiedHeader {
    fn default() -> Self {
        Self {
            hierarchy: TpmRh::Null.value().into(),
            metadata: TpmuTkVerifiedMeta::Verified,
        }
    }
}

impl TpmSized for TpmVerifiedHeader {
    const SIZE: usize = Self::METADATA_OFFSET + TpmAlgId::SIZE;

    fn len(&self) -> usize {
        match self.metadata {
            TpmuTkVerifiedMeta::DigestVerified(_) => Self::SIZE,
            TpmuTkVerifiedMeta::Verified | TpmuTkVerifiedMeta::MessageVerified => {
                Self::METADATA_OFFSET
            }
        }
    }
}

impl TpmMarshal for TpmVerifiedHeader {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        self.metadata.tag().marshal(writer)?;
        self.hierarchy.marshal(writer)?;
        if let TpmuTkVerifiedMeta::DigestVerified(alg) = self.metadata {
            alg.marshal(writer)?;
        }
        Ok(())
    }
}

impl TpmUnmarshal for TpmVerifiedHeader {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (tag, rest) = TpmSt::unmarshal(buffer)?;
        let (hierarchy, rest) =
            TpmiRhHierarchy::unmarshal(rest).map_err(|e| e.rebase(TpmSt::SIZE))?;
        let (metadata, rest) = match tag {
            TpmSt::Verified => (TpmuTkVerifiedMeta::Verified, rest),
            TpmSt::MessageVerified => (TpmuTkVerifiedMeta::MessageVerified, rest),
            TpmSt::DigestVerified => {
                let (alg, rest) =
                    TpmAlgId::unmarshal(rest).map_err(|e| e.rebase(Self::METADATA_OFFSET))?;
                (TpmuTkVerifiedMeta::DigestVerified(alg), rest)
            }
            _ => {
                return Err(TpmError::VariantNotAvailable {
                    offset: 0,
                    value: tag.value().into(),
                });
            }
        };
        Ok((Self::new(hierarchy, metadata)?, rest))
    }
}

impl<'a> crate::TpmField<'a> for TpmVerifiedHeader {
    type View = Self;

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self, &'a [u8])> {
        Self::unmarshal(buf)
    }
}

tpm_struct! {
    /// A ticket proving that the TPM verified a signature (`TPMT_TK_VERIFIED`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmtTkVerifiedWire,
    pub struct TpmtTkVerified {
        /// The verification operation, hierarchy and metadata.
        pub header: TpmVerifiedHeader,
        /// The ticket HMAC.
        pub hmac: Tpm2bDigest,
    }
}

tpm_struct! {
    /// A ticket proving a signed or secret authorization (`TPMT_TK_AUTH`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmtTkAuthWire,
    pub struct TpmtTkAuth {
        /// The ticket type.
        pub tag: TpmSt,
        /// The hierarchy whose proof value keys the ticket HMAC.
        pub hierarchy: TpmRh,
        /// The ticket HMAC.
        pub digest: Tpm2bDigest,
    }
}

tpm_struct! {
    /// A ticket proving that the TPM hashed data without a
    /// `TPM_GENERATED_VALUE` prefix (`TPMT_TK_HASHCHECK`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmtTkHashcheckWire,
    pub struct TpmtTkHashcheck {
        /// The ticket type.
        pub tag: TpmSt,
        /// The hierarchy whose proof value keys the ticket HMAC.
        pub hierarchy: TpmRh,
        /// The ticket HMAC.
        pub digest: Tpm2bDigest,
    }
}

tpm_struct_tagged! {
    /// A digest tagged with its hash algorithm (`TPMT_HA`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtHa {
        pub hash_alg: TpmAlgId,
        pub digest: TpmuHa,
    }
}

impl Default for TpmtHa {
    fn default() -> Self {
        Self {
            hash_alg: TpmAlgId::Null,
            digest: TpmuHa::default(),
        }
    }
}

tpm_struct_tagged! {
    /// A signature tagged with its scheme (`TPMT_SIGNATURE`).
    #[derive(Debug, PartialEq, Eq, Clone)]
    pub struct TpmtSignature {
        pub sig_alg: TpmAlgId,
        pub signature: crate::data::tpmu::TpmuSignature,
    }
}

tpm_struct_tagged! {
    /// A keyed-hash scheme (`TPMT_KEYEDHASH_SCHEME`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtKeyedhashScheme {
        pub scheme: TpmAlgId,
        pub details: TpmuKeyedhashScheme,
    }
}

tpm_struct_tagged! {
    /// A signing scheme (`TPMT_SIG_SCHEME`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtSigScheme {
        pub scheme: TpmAlgId,
        pub details: TpmuSigScheme,
    }
}

impl Default for TpmtSigScheme {
    fn default() -> Self {
        Self {
            scheme: TpmAlgId::Null,
            details: TpmuSigScheme::default(),
        }
    }
}

tpm_struct_tagged! {
    /// An RSA signing or encryption scheme (`TPMT_RSA_SCHEME`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtRsaScheme {
        pub scheme: TpmAlgId,
        pub details: crate::data::tpmu::TpmuAsymScheme,
    }
}

impl Default for TpmtRsaScheme {
    fn default() -> Self {
        Self {
            scheme: TpmAlgId::Null,
            details: crate::data::tpmu::TpmuAsymScheme::default(),
        }
    }
}

tpm_struct_tagged! {
    /// An ECC signing or key exchange scheme (`TPMT_ECC_SCHEME`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct TpmtEccScheme {
        pub scheme: TpmAlgId,
        pub details: crate::data::tpmu::TpmuAsymScheme,
    }
}

impl Default for TpmtEccScheme {
    fn default() -> Self {
        Self {
            scheme: TpmAlgId::Null,
            details: crate::data::tpmu::TpmuAsymScheme::default(),
        }
    }
}
