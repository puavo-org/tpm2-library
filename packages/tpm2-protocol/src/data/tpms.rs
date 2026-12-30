// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    TpmError, TpmMarshal, TpmResult, TpmSized, TpmUnmarshal, TpmUnmarshalTagged, TpmWriter,
    basic::{TpmHandle, TpmUint8, TpmUint16, TpmUint32, TpmUint64},
    constant::{TPM_GENERATED_VALUE, TPM_PCR_SELECT_MAX},
    data::{
        Tpm2b, Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bEccParameter, Tpm2bMaxNvBuffer, Tpm2bName,
        Tpm2bNonce, Tpm2bSensitiveData, TpmAlgId, TpmAt, TpmCap, TpmEccCurve, TpmPt, TpmRh, TpmSt,
        TpmaAct, TpmaAlgorithm, TpmaLocality, TpmaNv, TpmaNvExp, TpmaSession, TpmiAlgHash,
        TpmiRhNvExpIndex, TpmiYesNo, TpmlPcrSelection, TpmtEccScheme, TpmtHa, TpmtKdfScheme,
        TpmtKeyedhashScheme, TpmtRsaScheme, TpmtSymDefObject, TpmuAttest, TpmuAttestView,
        TpmuCapabilities,
    },
    tpm_struct,
};
use core::{
    convert::TryFrom,
    fmt::{Debug, Formatter},
    mem::size_of,
    ops::Deref,
};

/// A fixed-capacity list for a PCR selection bitmap.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TpmsPcrSelect {
    size: TpmUint8,
    data: [u8; TPM_PCR_SELECT_MAX as usize],
}

impl TpmsPcrSelect {
    /// Creates a new, empty `TpmsPcrSelect`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            size: TpmUint8::new(0),
            data: [0; TPM_PCR_SELECT_MAX as usize],
        }
    }

    /// Iterates over selected PCR indices in TPM digest order.
    pub fn indices(&self) -> impl Iterator<Item = u32> + '_ {
        (0u32..).zip(self.iter()).flat_map(|(offset, &byte)| {
            (0..8).filter_map(move |bit| (byte & (1 << bit) != 0).then_some(offset * 8 + bit))
        })
    }

    /// Clears the selected PCRs without changing the bitmap width.
    pub fn subtract(&mut self, read: &Self) {
        for (byte, mask) in self.data.iter_mut().zip(read.iter()) {
            *byte &= !mask;
        }
    }
}

impl Default for TpmsPcrSelect {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for TpmsPcrSelect {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data[..u8::from(self.size) as usize]
    }
}

impl TryFrom<&[u8]> for TpmsPcrSelect {
    type Error = TpmError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        if slice.len() > TPM_PCR_SELECT_MAX as usize {
            return Err(TpmError::TooManyItems {
                offset: 0,
                limit: TPM_PCR_SELECT_MAX as usize,
                actual: slice.len(),
            });
        }
        let mut pcr_select = Self::new();
        let len_u8 = u8::try_from(slice.len()).map_err(|_| TpmError::IntegerTooLarge {
            offset: 0,
            value: crate::tpm_value(slice.len()),
        })?;
        pcr_select.size = TpmUint8::from(len_u8);
        pcr_select.data[..slice.len()].copy_from_slice(slice);
        Ok(pcr_select)
    }
}

impl Debug for TpmsPcrSelect {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "TpmsPcrSelect(")?;
        for byte in self.iter() {
            write!(f, "{byte:02X}")?;
        }
        write!(f, ")")
    }
}

impl TpmSized for TpmsPcrSelect {
    const SIZE: usize = size_of::<TpmUint8>() + TPM_PCR_SELECT_MAX as usize;

    fn len(&self) -> usize {
        size_of::<TpmUint8>() + u8::from(self.size) as usize
    }
}

impl TpmMarshal for TpmsPcrSelect {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        self.size.marshal(writer)?;
        writer.write_bytes(self)
    }
}

impl<'a> crate::TpmField<'a> for TpmsPcrSelect {
    type View = &'a [u8];

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        let (size, remainder) = <TpmUint8 as crate::TpmCast>::cast_prefix(buf)?;
        let size = size.value() as usize;

        if size > TPM_PCR_SELECT_MAX as usize {
            return Err(TpmError::TooManyItems {
                offset: 0,
                limit: TPM_PCR_SELECT_MAX as usize,
                actual: size,
            });
        }

        remainder
            .split_at_checked(size)
            .ok_or(TpmError::UnexpectedEnd {
                offset: size_of::<TpmUint8>(),
                needed: size,
                available: remainder.len(),
            })
    }
}

impl TpmUnmarshal for TpmsPcrSelect {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (value, remainder) = <Self as crate::TpmField>::cast_prefix_field(buffer)?;
        Ok((Self::try_from(value)?, remainder))
    }
}

tpm_struct! {
    /// An attached component capability (`TPMS_AC_OUTPUT`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsAcOutputWire,
    pub struct TpmsAcOutput {
        /// The capability.
        pub tag: TpmAt,
        /// The capability value.
        pub data: TpmUint32,
    }
}

tpm_struct! {
    /// The state of an authenticated countdown timer (`TPMS_ACT_DATA`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    wire: TpmsActDataWire,
    pub struct TpmsActData {
        /// The timer handle.
        pub handle: TpmHandle,
        /// The remaining time in seconds.
        pub timeout: TpmUint32,
        /// The timer attributes.
        pub attributes: TpmaAct,
    }
}

tpm_struct! {
    /// An algorithm and its properties (`TPMS_ALG_PROPERTY`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsAlgPropertyWire,
    pub struct TpmsAlgProperty {
        /// The algorithm.
        pub alg: TpmAlgId,
        /// The properties of the algorithm.
        pub alg_properties: TpmaAlgorithm,
    }
}

tpm_struct! {
    /// A command authorization area (`TPMS_AUTH_COMMAND`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsAuthCommandWire,
    pub struct TpmsAuthCommand {
        /// The session handle or `TPM_RS_PW`.
        pub session_handle: TpmHandle,
        /// The caller nonce.
        pub nonce: Tpm2bNonce,
        /// The session attributes.
        pub session_attributes: TpmaSession,
        /// The HMAC or the password.
        pub hmac: Tpm2bAuth,
    }
}

tpm_struct! {
    /// A response authorization area (`TPMS_AUTH_RESPONSE`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsAuthResponseWire,
    pub struct TpmsAuthResponse {
        /// The TPM nonce.
        pub nonce: Tpm2bNonce,
        /// The session attributes.
        pub session_attributes: TpmaSession,
        /// The response HMAC, empty for a password session.
        pub hmac: Tpm2bAuth,
    }
}

/// Data returned by `TPM2_GetCapability` (`TPMS_CAPABILITY_DATA`).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct TpmsCapabilityData {
    /// The capability group, which selects the variant of `data`.
    pub capability: TpmCap,
    /// The capability values.
    pub data: TpmuCapabilities,
}

impl TpmSized for TpmsCapabilityData {
    const SIZE: usize = size_of::<TpmUint32>() + TpmuCapabilities::SIZE;
    fn len(&self) -> usize {
        self.capability.len() + self.data.len()
    }
}

impl TpmMarshal for TpmsCapabilityData {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        self.capability.marshal(writer)?;
        self.data.marshal(writer)
    }
}

impl TpmUnmarshal for TpmsCapabilityData {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (capability, buffer) = TpmCap::unmarshal(buffer)?;
        let (data, buffer) = TpmuCapabilities::unmarshal_tagged(capability, buffer)?;
        Ok((Self { capability, data }, buffer))
    }
}

tpm_struct! {
    /// The clock state of the TPM (`TPMS_CLOCK_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsClockInfoWire,
    pub struct TpmsClockInfo {
        /// Milliseconds the TPM has been powered since the clock was last set.
        pub clock: TpmUint64,
        /// The number of TPM resets since the last `TPM2_Clear`.
        pub reset_count: TpmUint32,
        /// The number of restarts and resumes since the last reset.
        pub restart_count: TpmUint32,
        /// `YES` if `clock` has not been reported with a lower value.
        pub safe: TpmiYesNo,
    }
}

tpm_struct! {
    /// A saved session or object context (`TPMS_CONTEXT`).
    #[derive(Debug, PartialEq, Eq, Clone)]
    wire: TpmsContextWire,
    pub struct TpmsContext {
        /// The sequence number that prevents replay of the context.
        pub sequence: TpmUint64,
        /// The saved context handle.
        pub saved_handle: TpmHandle,
        /// The hierarchy of the context.
        pub hierarchy: TpmRh,
        /// The integrity-protected and encrypted context.
        pub context_blob: Tpm2b,
    }
}

tpm_struct! {
    /// The environment at object creation (`TPMS_CREATION_DATA`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsCreationDataWire,
    pub struct TpmsCreationData {
        /// The PCRs included in `pcr_digest`.
        pub pcr_select: TpmlPcrSelection,
        /// The digest of the selected PCRs.
        pub pcr_digest: Tpm2bDigest,
        /// The locality of the creating command.
        pub locality: TpmaLocality,
        /// The Name algorithm of the parent.
        pub parent_name_alg: TpmAlgId,
        /// The Name of the parent.
        pub parent_name: Tpm2bName,
        /// The Qualified Name of the parent.
        pub parent_qualified_name: Tpm2bName,
        /// Data supplied by the caller.
        pub outside_info: Tpm2bData,
    }
}

tpm_struct! {
    /// An ECC point (`TPMS_ECC_POINT`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsEccPointWire,
    pub struct TpmsEccPoint {
        /// The X coordinate.
        pub x: Tpm2bEccParameter,
        /// The Y coordinate.
        pub y: Tpm2bEccParameter,
    }
}

tpm_struct! {
    /// An empty structure (`TPMS_EMPTY`).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    wire: TpmsEmptyWire,
    pub struct TpmsEmpty {}
}

tpm_struct! {
    /// Public parameters of a keyed-hash object (`TPMS_KEYEDHASH_PARMS`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsKeyedhashParmsWire,
    pub struct TpmsKeyedhashParms {
        /// The HMAC or XOR scheme, or `TPM_ALG_NULL` for sealed data.
        pub scheme: TpmtKeyedhashScheme,
    }
}

tpm_struct! {
    /// Retry counter and limit for a PIN index (`TPMS_NV_PIN_COUNTER_PARAMETERS`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsNvPinCounterParametersWire,
    pub struct TpmsNvPinCounterParameters {
        /// Current number of counted authorizations.
        pub pin_count: TpmUint32,
        /// Maximum count before authorization is blocked.
        pub pin_limit: TpmUint32,
    }
}

tpm_struct! {
    /// The public area of an NV index (`TPMS_NV_PUBLIC`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsNvPublicWire,
    pub struct TpmsNvPublic {
        /// The NV index handle.
        pub nv_index: TpmHandle,
        /// The Name algorithm.
        pub name_alg: TpmAlgId,
        /// The index attributes.
        pub attributes: TpmaNv,
        /// The authorization policy digest.
        pub auth_policy: Tpm2bDigest,
        /// The size of the data area in bytes.
        pub data_size: TpmUint16,
    }
}

tpm_struct! {
    /// The public area of an NV index with extended attributes
    /// (`TPMS_NV_PUBLIC_EXP_ATTR`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsNvPublicExpAttrWire,
    pub struct TpmsNvPublicExpAttr {
        /// The NV index handle.
        pub nv_index: TpmiRhNvExpIndex,
        /// The Name algorithm.
        pub name_alg: TpmAlgId,
        /// The extended index attributes.
        pub attributes: TpmaNvExp,
        /// The authorization policy digest.
        pub auth_policy: Tpm2bDigest,
        /// The size of the data area in bytes.
        pub data_size: TpmUint16,
    }
}

/// The selected PCRs of one bank (`TPMS_PCR_SELECTION`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct TpmsPcrSelection {
    /// The bank.
    pub hash: TpmAlgId,
    /// The bitmap of selected PCRs.
    pub pcr_select: TpmsPcrSelect,
}

impl TpmSized for TpmsPcrSelection {
    const SIZE: usize = TpmAlgId::SIZE + 1 + TPM_PCR_SELECT_MAX as usize;

    fn len(&self) -> usize {
        self.hash.len() + self.pcr_select.len()
    }
}

impl TpmMarshal for TpmsPcrSelection {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        self.hash.marshal(writer)?;
        self.pcr_select.marshal(writer)
    }
}

impl<'a> crate::TpmField<'a> for TpmsPcrSelection {
    type View = (TpmAlgId, &'a [u8]);

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        let (hash, buf) = <TpmAlgId as crate::TpmField>::cast_prefix_field(buf)?;
        let (pcr_select, buf) = <TpmsPcrSelect as crate::TpmField>::cast_prefix_field(buf)?;

        Ok(((hash, pcr_select), buf))
    }
}

impl TpmUnmarshal for TpmsPcrSelection {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (hash, buffer) = TpmAlgId::unmarshal(buffer)?;
        let (pcr_select, buffer) = TpmsPcrSelect::unmarshal(buffer)?;
        Ok((Self { hash, pcr_select }, buffer))
    }
}

tpm_struct! {
    /// The sensitive values of an object to create (`TPMS_SENSITIVE_CREATE`).
    #[derive(Debug, Default, PartialEq, Eq, Clone)]
    wire: TpmsSensitiveCreateWire,
    pub struct TpmsSensitiveCreate {
        /// The authorization value.
        pub user_auth: Tpm2bAuth,
        /// The data to seal, or the key of a symmetric or keyed-hash object.
        pub data: Tpm2bSensitiveData,
    }
}

tpm_struct! {
    /// Public parameters of a symmetric cipher object (`TPMS_SYMCIPHER_PARMS`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsSymcipherParmsWire,
    pub struct TpmsSymcipherParms {
        /// The cipher, key size and mode.
        pub sym: TpmtSymDefObject,
    }
}

tpm_struct! {
    /// A TPM property and its value (`TPMS_TAGGED_PROPERTY`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    wire: TpmsTaggedPropertyWire,
    pub struct TpmsTaggedProperty {
        /// The property.
        pub property: TpmPt,
        /// The property value.
        pub value: TpmUint32,
    }
}

tpm_struct! {
    /// The policy of a permanent handle (`TPMS_TAGGED_POLICY`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    wire: TpmsTaggedPolicyWire,
    pub struct TpmsTaggedPolicy {
        /// The permanent handle.
        pub handle: TpmHandle,
        /// The policy digest and its hash algorithm.
        pub policy_hash: TpmtHa,
    }
}

tpm_struct! {
    /// The time and clock state of the TPM (`TPMS_TIME_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsTimeInfoWire,
    pub struct TpmsTimeInfo {
        /// Milliseconds since the last `TPM_Init`.
        pub time: TpmUint64,
        /// The clock state.
        pub clock_info: TpmsClockInfo,
    }
}

tpm_struct! {
    /// An RSASSA or RSAPSS signature (`TPMS_SIGNATURE_RSA`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsSignatureRsaWire,
    pub struct TpmsSignatureRsa {
        /// The hash algorithm of the signed digest.
        pub hash: TpmAlgId,
        /// The signature.
        pub sig: crate::data::Tpm2bPublicKeyRsa,
    }
}

tpm_struct! {
    /// An ECC signature (`TPMS_SIGNATURE_ECC`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsSignatureEccWire,
    pub struct TpmsSignatureEcc {
        /// The hash algorithm of the signed digest.
        pub hash: TpmAlgId,
        /// The `r` component.
        pub signature_r: Tpm2bEccParameter,
        /// The `s` component.
        pub signature_s: Tpm2bEccParameter,
    }
}

tpm_struct! {
    /// The attested data of `TPM2_GetTime` (`TPMS_TIME_ATTEST_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsTimeAttestInfoWire,
    pub struct TpmsTimeAttestInfo {
        /// The time and clock state.
        pub time: TpmsTimeInfo,
        /// The firmware version.
        pub firmware_version: TpmUint64,
    }
}

tpm_struct! {
    /// The attested data of `TPM2_Certify` (`TPMS_CERTIFY_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsCertifyInfoWire,
    pub struct TpmsCertifyInfo {
        /// The Name of the certified object.
        pub name: Tpm2bName,
        /// The Qualified Name of the certified object.
        pub qualified_name: Tpm2bName,
    }
}

tpm_struct! {
    /// The attested data of `TPM2_Quote` (`TPMS_QUOTE_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsQuoteInfoWire,
    pub struct TpmsQuoteInfo {
        /// The quoted PCRs.
        pub pcr_select: TpmlPcrSelection,
        /// The digest of the quoted PCR values.
        pub pcr_digest: Tpm2bDigest,
    }
}

tpm_struct! {
    /// The attested data of `TPM2_GetCommandAuditDigest`
    /// (`TPMS_COMMAND_AUDIT_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsCommandAuditInfoWire,
    pub struct TpmsCommandAuditInfo {
        /// The audit counter.
        pub audit_counter: TpmUint64,
        /// The hash algorithm of the audit digest.
        pub digest_alg: TpmAlgId,
        /// The audit digest.
        pub audit_digest: Tpm2bDigest,
        /// The digest of the audited command codes.
        pub command_digest: Tpm2bDigest,
    }
}

tpm_struct! {
    /// The attested data of `TPM2_GetSessionAuditDigest`
    /// (`TPMS_SESSION_AUDIT_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default, Copy)]
    wire: TpmsSessionAuditInfoWire,
    pub struct TpmsSessionAuditInfo {
        /// `YES` if the session was exclusive for all audited commands.
        pub exclusive_session: TpmiYesNo,
        /// The session audit digest.
        pub session_digest: Tpm2bDigest,
    }
}

tpm_struct! {
    /// The attested data of `TPM2_CertifyCreation` (`TPMS_CREATION_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsCreationInfoWire,
    pub struct TpmsCreationInfo {
        /// The Name of the object.
        pub object_name: Tpm2bName,
        /// The digest of its creation data.
        pub creation_hash: Tpm2bDigest,
    }
}

tpm_struct! {
    /// The attested data of `TPM2_NV_Certify` (`TPMS_NV_CERTIFY_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsNvCertifyInfoWire,
    pub struct TpmsNvCertifyInfo {
        /// The Name of the NV index.
        pub index_name: Tpm2bName,
        /// The offset of the certified data.
        pub offset: TpmUint16,
        /// The certified data.
        pub nv_contents: Tpm2bMaxNvBuffer,
    }
}

tpm_struct! {
    /// The attested digest of `TPM2_NV_Certify` with an empty range
    /// (`TPMS_NV_DIGEST_CERTIFY_INFO`).
    #[derive(Debug, PartialEq, Eq, Clone, Default)]
    wire: TpmsNvDigestCertifyInfoWire,
    pub struct TpmsNvDigestCertifyInfo {
        /// The Name of the NV index.
        pub index_name: Tpm2bName,
        /// The digest of the index contents.
        pub nv_digest: Tpm2bDigest,
    }
}

tpm_struct! {
    /// The parameters of an ECC curve (`TPMS_ALGORITHM_DETAIL_ECC`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsAlgorithmDetailEccWire,
    pub struct TpmsAlgorithmDetailEcc {
        /// The curve.
        pub curve_id: TpmEccCurve,
        /// The key size in bits.
        pub key_size: TpmUint16,
        /// The default KDF, if any.
        pub kdf: TpmtKdfScheme,
        /// The default signing scheme, if any.
        pub sign: TpmtEccScheme,
        /// The field modulus.
        pub p: Tpm2bEccParameter,
        /// The coefficient `a` of the curve equation.
        pub a: Tpm2bEccParameter,
        /// The coefficient `b` of the curve equation.
        pub b: Tpm2bEccParameter,
        /// The X coordinate of the base point.
        pub gx: Tpm2bEccParameter,
        /// The Y coordinate of the base point.
        pub gy: Tpm2bEccParameter,
        /// The order of the base point.
        pub n: Tpm2bEccParameter,
        /// The cofactor.
        pub h: Tpm2bEccParameter,
    }
}

/// The structure signed by attestation commands (`TPMS_ATTEST`).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct TpmsAttest {
    /// The attestation type, which selects the variant of `attested`.
    pub attest_type: TpmSt,
    /// The Qualified Name of the signing key.
    pub qualified_signer: Tpm2bName,
    /// The qualifying data supplied by the caller.
    pub extra_data: Tpm2bData,
    /// The clock state, obfuscated outside the endorsement and platform
    /// hierarchies.
    pub clock_info: TpmsClockInfo,
    /// The firmware version, obfuscated like `clock_info`.
    pub firmware_version: TpmUint64,
    /// The attested data.
    pub attested: TpmuAttest,
}

impl TpmSized for TpmsAttest {
    const SIZE: usize = size_of::<TpmUint32>()
        + TpmSt::SIZE
        + Tpm2bName::SIZE
        + Tpm2bData::SIZE
        + TpmsClockInfo::SIZE
        + size_of::<TpmUint64>()
        + TpmuAttest::SIZE;
    fn len(&self) -> usize {
        size_of::<TpmUint32>()
            + self.attest_type.len()
            + self.qualified_signer.len()
            + self.extra_data.len()
            + self.clock_info.len()
            + size_of::<TpmUint64>()
            + self.attested.len()
    }
}

impl TpmMarshal for TpmsAttest {
    fn marshal(&self, writer: &mut TpmWriter) -> TpmResult<()> {
        crate::basic::TpmUint32::from(TPM_GENERATED_VALUE).marshal(writer)?;
        self.attest_type.marshal(writer)?;
        self.qualified_signer.marshal(writer)?;
        self.extra_data.marshal(writer)?;
        self.clock_info.marshal(writer)?;
        self.firmware_version.marshal(writer)?;
        self.attested.marshal(writer)
    }
}

impl TpmUnmarshal for TpmsAttest {
    fn unmarshal(buffer: &[u8]) -> TpmResult<(Self, &[u8])> {
        let (magic, buffer) = TpmUint32::unmarshal(buffer)?;
        if magic.value() != TPM_GENERATED_VALUE {
            return Err(TpmError::InvalidMagicNumber {
                offset: 0,
                value: u64::from(magic.value()),
            });
        }

        let (attest_type, buffer) = TpmSt::unmarshal(buffer)?;
        let (qualified_signer, buffer) = Tpm2bName::unmarshal(buffer)?;
        let (extra_data, buffer) = Tpm2bData::unmarshal(buffer)?;
        let (clock_info, buffer) = TpmsClockInfo::unmarshal(buffer)?;
        let (firmware_version, buffer) = TpmUint64::unmarshal(buffer)?;
        let (attested, buffer) = TpmuAttest::unmarshal_tagged(attest_type, buffer)?;

        Ok((
            Self {
                attest_type,
                qualified_signer,
                extra_data,
                clock_info,
                firmware_version,
                attested,
            },
            buffer,
        ))
    }
}

/// Borrowed view over a marshaled [`TpmsAttest`].
///
/// The cast checks the magic word against [`TPM_GENERATED_VALUE`]. The view
/// omits that field.
pub struct TpmsAttestView<'a> {
    /// The attestation structure tag selecting the [`attested`](Self::attested) body.
    pub attest_type: TpmSt,
    /// Borrowed qualified name of the signing key.
    pub qualified_signer: <Tpm2bName as crate::TpmField<'a>>::View,
    /// Borrowed caller-provided qualifying data.
    pub extra_data: <Tpm2bData as crate::TpmField<'a>>::View,
    /// Borrowed TPM clock information.
    pub clock_info: <TpmsClockInfo as crate::TpmField<'a>>::View,
    /// TPM firmware version.
    pub firmware_version: u64,
    /// Borrowed attestation body selected by [`attest_type`](Self::attest_type).
    pub attested: TpmuAttestView<'a>,
}

impl<'a> crate::TpmField<'a> for TpmsAttest {
    type View = TpmsAttestView<'a>;

    fn cast_prefix_field(buf: &'a [u8]) -> TpmResult<(Self::View, &'a [u8])> {
        let (magic, buf) = <TpmUint32 as crate::TpmField>::cast_prefix_field(buf)?;
        if magic.value() != TPM_GENERATED_VALUE {
            return Err(TpmError::InvalidMagicNumber {
                offset: 0,
                value: u64::from(magic.value()),
            });
        }

        let (attest_type, buf) = <TpmSt as crate::TpmField>::cast_prefix_field(buf)?;
        let (qualified_signer, buf) = <Tpm2bName as crate::TpmField>::cast_prefix_field(buf)?;
        let (extra_data, buf) = <Tpm2bData as crate::TpmField>::cast_prefix_field(buf)?;
        let (clock_info, buf) = <TpmsClockInfo as crate::TpmField>::cast_prefix_field(buf)?;
        let (firmware_version, buf) = <TpmUint64 as crate::TpmField>::cast_prefix_field(buf)?;
        let (attested, buf) = TpmuAttest::cast_tagged(attest_type, buf)?;

        Ok((
            TpmsAttestView {
                attest_type,
                qualified_signer,
                extra_data,
                clock_info,
                firmware_version: firmware_version.value(),
                attested,
            },
            buf,
        ))
    }
}

tpm_struct! {
    /// A scheme parameterized by a hash algorithm (`TPMS_SCHEME_HASH`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsSchemeHashWire,
    pub struct TpmsSchemeHash {
        /// The hash algorithm.
        pub hash_alg: TpmiAlgHash,
    }
}

tpm_struct! {
    /// ECDAA signing parameters (`TPMS_SCHEME_ECDAA`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsSchemeEcdaaWire,
    pub struct TpmsSchemeEcdaa {
        /// The message hash algorithm.
        pub hash_alg: TpmiAlgHash,
        /// The counter returned by `TPM2_Commit` for the signing operation.
        pub count: TpmUint16,
    }
}

/// The parameters of an HMAC scheme (`TPMS_SCHEME_HMAC`).
pub type TpmsSchemeHmac = TpmsSchemeHash;

tpm_struct! {
    /// The parameters of the XOR obfuscation scheme (`TPMS_SCHEME_XOR`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsSchemeXorWire,
    pub struct TpmsSchemeXor {
        /// The hash algorithm of the KDF.
        pub hash_alg: TpmiAlgHash,
        /// The key derivation function identifier (`TPMI_ALG_KDF`).
        pub kdf: TpmAlgId,
    }
}

tpm_struct! {
    /// Public parameters of an RSA key (`TPMS_RSA_PARMS`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsRsaParmsWire,
    pub struct TpmsRsaParms {
        /// The symmetric algorithm of a storage key, or `TPM_ALG_NULL`.
        pub symmetric: TpmtSymDefObject,
        /// The signing or encryption scheme, or `TPM_ALG_NULL`.
        pub scheme: TpmtRsaScheme,
        /// The modulus size in bits.
        pub key_bits: TpmUint16,
        /// The public exponent, or 0 for 65537.
        pub exponent: TpmUint32,
    }
}

tpm_struct! {
    /// Public parameters of an ECC key (`TPMS_ECC_PARMS`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    wire: TpmsEccParmsWire,
    pub struct TpmsEccParms {
        /// The symmetric algorithm of a storage key, or `TPM_ALG_NULL`.
        pub symmetric: TpmtSymDefObject,
        /// The signing or key exchange scheme, or `TPM_ALG_NULL`.
        pub scheme: TpmtEccScheme,
        /// The curve.
        pub curve_id: TpmEccCurve,
        /// The key derivation function, or `TPM_ALG_NULL`.
        pub kdf: TpmtKdfScheme,
    }
}
