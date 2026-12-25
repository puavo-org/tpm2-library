// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

mod rc;

pub use self::rc::*;
pub use crate::registry::TpmCc;

use crate::tpm_enum;

tpm_enum! {
    /// Algorithm identifiers (`TPM_ALG_ID`).
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Copy, Clone, Hash, Default)]
    pub enum TpmAlgId(TpmUint16) {
        (Error, 0x0000, "TPM_ALG_ERROR"),
        (Rsa, 0x0001, "TPM_ALG_RSA"),
        (Tdes, 0x0003, "TPM_ALG_TDES"),
        (Sha1, 0x0004, "TPM_ALG_SHA1"),
        (Hmac, 0x0005, "TPM_ALG_HMAC"),
        (Aes, 0x0006, "TPM_ALG_AES"),
        (Mgf1, 0x0007, "TPM_ALG_MGF1"),
        (KeyedHash, 0x0008, "TPM_ALG_KEYEDHASH"),
        (Xor, 0x000A, "TPM_ALG_XOR"),
        (Sha256, 0x000B, "TPM_ALG_SHA256"),
        (Sha384, 0x000C, "TPM_ALG_SHA384"),
        (Sha512, 0x000D, "TPM_ALG_SHA512"),
        (Sha256_192, 0x000E, "TPM_ALG_SHA256_192"),
        #[default]
        (Null, 0x0010, "TPM_ALG_NULL"),
        (Sm3_256, 0x0012, "TPM_ALG_SM3_256"),
        (Sm4, 0x0013, "TPM_ALG_SM4"),
        (Rsassa, 0x0014, "TPM_ALG_RSASSA"),
        (Rsaes, 0x0015, "TPM_ALG_RSAES"),
        (Rsapss, 0x0016, "TPM_ALG_RSAPSS"),
        (Oaep, 0x0017, "TPM_ALG_OAEP"),
        (Ecdsa, 0x0018, "TPM_ALG_ECDSA"),
        (Ecdh, 0x0019, "TPM_ALG_ECDH"),
        (Ecdaa, 0x001A, "TPM_ALG_ECDAA"),
        (Sm2, 0x001B, "TPM_ALG_SM2"),
        (Ecschnorr, 0x001C, "TPM_ALG_ECSCHNORR"),
        (Ecmqv, 0x001D, "TPM_ALG_ECMQV"),
        (Kdf1Sp800_56A, 0x0020, "TPM_ALG_KDF1_SP800_56A"),
        (Kdf2, 0x0021, "TPM_ALG_KDF2"),
        (Kdf1Sp800_108, 0x0022, "TPM_ALG_KDF1_SP800_108"),
        (Ecc, 0x0023, "TPM_ALG_ECC"),
        (SymCipher, 0x0025, "TPM_ALG_SYMCIPHER"),
        (Camellia, 0x0026, "TPM_ALG_CAMELLIA"),
        (Sha3_256, 0x0027, "TPM_ALG_SHA3_256"),
        (Sha3_384, 0x0028, "TPM_ALG_SHA3_384"),
        (Sha3_512, 0x0029, "TPM_ALG_SHA3_512"),
        (Shake128, 0x002A, "TPM_ALG_SHAKE_128"),
        (Shake256, 0x002B, "TPM_ALG_SHAKE_256"),
        (Shake256_192, 0x002C, "TPM_ALG_SHAKE_256_192"),
        (Shake256_256, 0x002D, "TPM_ALG_SHAKE_256_256"),
        (Shake256_512, 0x002E, "TPM_ALG_SHAKE_256_512"),
        (Cmac, 0x003F, "TPM_ALG_CMAC"),
        (Ctr, 0x0040, "TPM_ALG_CTR"),
        (Ofb, 0x0041, "TPM_ALG_OFB"),
        (Cbc, 0x0042, "TPM_ALG_CBC"),
        (Cfb, 0x0043, "TPM_ALG_CFB"),
        (Ecb, 0x0044, "TPM_ALG_ECB"),
        (Ccm, 0x0050, "TPM_ALG_CCM"),
        (Gcm, 0x0051, "TPM_ALG_GCM"),
        (Kw, 0x0052, "TPM_ALG_KW"),
        (Kwp, 0x0053, "TPM_ALG_KWP"),
        (Eax, 0x0054, "TPM_ALG_EAX"),
        (Eddsa, 0x0060, "TPM_ALG_EDDSA"),
        (EddsaPh, 0x0061, "TPM_ALG_EDDSA_PH"),
        (Lms, 0x0070, "TPM_ALG_LMS"),
        (Xmss, 0x0071, "TPM_ALG_XMSS"),
        (Keyedxof, 0x0080, "TPM_ALG_KEYEDXOF"),
        (Kmacxof128, 0x0081, "TPM_ALG_KMACXOF128"),
        (Kmacxof256, 0x0082, "TPM_ALG_KMACXOF256"),
        (Kmac128, 0x0090, "TPM_ALG_KMAC128"),
        (Kmac256, 0x0091, "TPM_ALG_KMAC256"),
    }
}

impl TpmAlgId {
    /// Returns the digest size in bytes for a hash algorithm selector.
    #[must_use]
    pub(crate) const fn digest_size(self) -> Option<usize> {
        match self {
            Self::Sha1 => Some(20),
            Self::Sha256_192 | Self::Shake256_192 => Some(24),
            Self::Sha256 | Self::Sm3_256 | Self::Sha3_256 | Self::Shake256_256 => Some(32),
            Self::Sha384 | Self::Sha3_384 => Some(48),
            Self::Sha512 | Self::Sha3_512 | Self::Shake256_512 => Some(64),
            _ => None,
        }
    }
}

/// A symmetric block cipher mode (`TPMI_ALG_CIPHER_MODE`).
pub type TpmiAlgCipherMode = TpmAlgId;

tpm_enum! {
    /// Attestation command types for `TPM2_AC_GetCapability` (`TPM_AT`).
    #[derive(Debug, Default, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmAt(TpmUint32) {
        #[default]
        (Any, 0x0000_0000, "TPM_AT_ANY"),
        (Error, 0x0000_0001, "TPM_AT_ERROR"),
        (Pv1, 0x0000_0002, "TPM_AT_PV1"),
        (Vend, 0x8000_0000, "TPM_AT_VEND"),
    }
}

tpm_enum! {
    /// Capability groups for `TPM2_GetCapability` (`TPM_CAP`).
    #[derive(Debug, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmCap(TpmUint32) {
        (Algs, 0x0000_0000, "TPM_CAP_ALGS"),
        (Handles, 0x0000_0001, "TPM_CAP_HANDLES"),
        (Commands, 0x0000_0002, "TPM_CAP_COMMANDS"),
        (PpCommands, 0x0000_0003, "TPM_CAP_PP_COMMANDS"),
        (AuditCommands, 0x0000_0004, "TPM_CAP_AUDIT_COMMANDS"),
        (Pcrs, 0x0000_0005, "TPM_CAP_PCRS"),
        (TpmProperties, 0x0000_0006, "TPM_CAP_TPM_PROPERTIES"),
        (PcrProperties, 0x0000_0007, "TPM_CAP_PCR_PROPERTIES"),
        (EccCurves, 0x0000_0008, "TPM_CAP_ECC_CURVES"),
        (AuthPolicies, 0x0000_0009, "TPM_CAP_AUTH_POLICIES"),
        (Act, 0x0000_000A, "TPM_CAP_ACT"),
        (VendorProperty, 0x0000_0100, "TPM_CAP_VENDOR_PROPERTY"),
    }
}

tpm_enum! {
    /// Clock rate adjustments for `TPM2_ClockRateAdjust` (`TPM_CLOCK_ADJUST`).
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Copy, Clone, Hash, Default)]
    pub enum TpmClockAdjust(TpmInt8) {
        (CoarseSlower, -3, "TPM_CLOCK_COARSE_SLOWER"),
        (MediumSlower, -2, "TPM_CLOCK_MEDIUM_SLOWER"),
        (FineSlower, -1, "TPM_CLOCK_FINE_SLOWER"),
        #[default]
        (NoChange, 0, "TPM_CLOCK_NO_CHANGE"),
        (FineFaster, 1, "TPM_CLOCK_FINE_FASTER"),
        (MediumFaster, 2, "TPM_CLOCK_MEDIUM_FASTER"),
        (CoarseFaster, 3, "TPM_CLOCK_COARSE_FASTER"),
    }
}

tpm_enum! {
    /// Comparison operators for `TPM2_PolicyCounterTimer` and `TPM2_PolicyNV` (`TPM_EO`).
    #[derive(Debug, Default, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmEo(TpmUint16) {
        #[default]
        (Eq, 0x0000, "TPM_EO_EQ"),
        (Neq, 0x0001, "TPM_EO_NEQ"),
        (SignedGt, 0x0002, "TPM_EO_SIGNED_GT"),
        (UnsignedGt, 0x0003, "TPM_EO_UNSIGNED_GT"),
        (SignedLt, 0x0004, "TPM_EO_SIGNED_LT"),
        (UnsignedLt, 0x0005, "TPM_EO_UNSIGNED_LT"),
        (SignedGe, 0x0006, "TPM_EO_SIGNED_GE"),
        (UnsignedGe, 0x0007, "TPM_EO_UNSIGNED_GE"),
        (SignedLe, 0x0008, "TPM_EO_SIGNED_LE"),
        (UnsignedLe, 0x0009, "TPM_EO_UNSIGNED_LE"),
        (Bitset, 0x000A, "TPM_EO_BITSET"),
        (Bitclear, 0x000B, "TPM_EO_BITCLEAR"),
    }
}

tpm_enum! {
    /// ECC curve identifiers (`TPM_ECC_CURVE`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy, Hash)]
    pub enum TpmEccCurve(TpmUint16) {
        #[default]
        (None, 0x0000, "TPM_ECC_NONE"),
        (NistP192, 0x0001, "TPM_ECC_NIST_P192"),
        (NistP224, 0x0002, "TPM_ECC_NIST_P224"),
        (NistP256, 0x0003, "TPM_ECC_NIST_P256"),
        (NistP384, 0x0004, "TPM_ECC_NIST_P384"),
        (NistP521, 0x0005, "TPM_ECC_NIST_P521"),
        (BnP256, 0x0010, "TPM_ECC_BN_P256"),
        (BnP638, 0x0011, "TPM_ECC_BN_P638"),
        (Sm2P256, 0x0020, "TPM_ECC_SM2_P256"),
        (BpP256R1, 0x0030, "TPM_ECC_BP_P256_R1"),
        (BpP384R1, 0x0031, "TPM_ECC_BP_P384_R1"),
        (BpP512R1, 0x0032, "TPM_ECC_BP_P512_R1"),
        (Curve25519, 0x0040, "TPM_ECC_CURVE_25519"),
        (Curve448, 0x0041, "TPM_ECC_CURVE_448"),
    }
}

tpm_enum! {
    /// Handle types, the most significant octet of a handle (`TPM_HT`).
    #[derive(Debug, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmHt(TpmUint8) {
        (Pcr, 0x00, "TPM_HT_PCR"),
        (NvIndex, 0x01, "TPM_HT_NV_INDEX"),
        (HmacSession, 0x02, "TPM_HT_HMAC_SESSION"),
        (PolicySession, 0x03, "TPM_HT_POLICY_SESSION"),
        (ExternalNv, 0x11, "TPM_HT_EXTERNAL_NV"),
        (PermanentNv, 0x12, "TPM_HT_PERMANENT_NV"),
        (Permanent, 0x40, "TPM_HT_PERMANENT"),
        (Transient, 0x80, "TPM_HT_TRANSIENT"),
        (Persistent, 0x81, "TPM_HT_PERSISTENT"),
        (Ac, 0x90, "TPM_HT_AC"),
    }
}

impl TpmHt {
    /// `TPM_HT_LOADED_SESSION`, which shares its value with HMAC sessions.
    pub const LOADED_SESSION: TpmHt = TpmHt::HmacSession;
    /// `TPM_HT_SAVED_SESSION`, which shares its value with policy sessions.
    pub const SAVED_SESSION: TpmHt = TpmHt::PolicySession;

    /// Returns the type encoded in the most significant octet of `handle`.
    #[must_use]
    pub fn from_handle(handle: u32) -> Option<Self> {
        Self::try_from(handle.to_be_bytes()[0]).ok()
    }

    /// Returns the first handle of this type, such as `TRANSIENT_FIRST` for
    /// [`TpmHt::Transient`].
    #[must_use]
    pub const fn first_handle(self) -> u32 {
        u32::from_be_bytes([self.value(), 0, 0, 0])
    }
}

tpm_enum! {
    /// Fixed and variable TPM property tags (`TPM_PT`).
    #[derive(Debug, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmPt(TpmUint32) {
        (FamilyIndicator, 0x100, "TPM_PT_FAMILY_INDICATOR"),
        (Level, 0x101, "TPM_PT_LEVEL"),
        (Revision, 0x102, "TPM_PT_REVISION"),
        (DayOfYear, 0x103, "TPM_PT_DAY_OF_YEAR"),
        (Year, 0x104, "TPM_PT_YEAR"),
        (Manufacturer, 0x105, "TPM_PT_MANUFACTURER"),
        (VendorString1, 0x106, "TPM_PT_VENDOR_STRING_1"),
        (VendorString2, 0x107, "TPM_PT_VENDOR_STRING_2"),
        (VendorString3, 0x108, "TPM_PT_VENDOR_STRING_3"),
        (VendorString4, 0x109, "TPM_PT_VENDOR_STRING_4"),
        (VendorTpmType, 0x10A, "TPM_PT_VENDOR_TPM_TYPE"),
        (FirmwareVersion1, 0x10B, "TPM_PT_FIRMWARE_VERSION_1"),
        (FirmwareVersion2, 0x10C, "TPM_PT_FIRMWARE_VERSION_2"),
        (InputBuffer, 0x10D, "TPM_PT_INPUT_BUFFER"),
        (HrTransientMin, 0x10E, "TPM_PT_HR_TRANSIENT_MIN"),
        (HrPersistentMin, 0x10F, "TPM_PT_HR_PERSISTENT_MIN"),
        (HrLoadedMin, 0x110, "TPM_PT_HR_LOADED_MIN"),
        (ActiveSessionsMax, 0x111, "TPM_PT_ACTIVE_SESSIONS_MAX"),
        (PcrCount, 0x112, "TPM_PT_PCR_COUNT"),
        (PcrSelectMin, 0x113, "TPM_PT_PCR_SELECT_MIN"),
        (ContextGapMax, 0x114, "TPM_PT_CONTEXT_GAP_MAX"),
        (NvCountersMax, 0x116, "TPM_PT_NV_COUNTERS_MAX"),
        (NvIndexMax, 0x117, "TPM_PT_NV_INDEX_MAX"),
        (Memory, 0x118, "TPM_PT_MEMORY"),
        (ClockUpdate, 0x119, "TPM_PT_CLOCK_UPDATE"),
        (ContextHash, 0x11A, "TPM_PT_CONTEXT_HASH"),
        (ContextSym, 0x11B, "TPM_PT_CONTEXT_SYM"),
        (ContextSymSize, 0x11C, "TPM_PT_CONTEXT_SYM_SIZE"),
        (OrderlyCount, 0x11D, "TPM_PT_ORDERLY_COUNT"),
        (MaxCommandSize, 0x11E, "TPM_PT_MAX_COMMAND_SIZE"),
        (MaxResponseSize, 0x11F, "TPM_PT_MAX_RESPONSE_SIZE"),
        (MaxDigest, 0x120, "TPM_PT_MAX_DIGEST"),
        (MaxObjectContext, 0x121, "TPM_PT_MAX_OBJECT_CONTEXT"),
        (MaxSessionContext, 0x122, "TPM_PT_MAX_SESSION_CONTEXT"),
        (PsFamilyIndicator, 0x123, "TPM_PT_PS_FAMILY_INDICATOR"),
        (PsLevel, 0x124, "TPM_PT_PS_LEVEL"),
        (PsRevision, 0x125, "TPM_PT_PS_REVISION"),
        (PsDayOfYear, 0x126, "TPM_PT_PS_DAY_OF_YEAR"),
        (PsYear, 0x127, "TPM_PT_PS_YEAR"),
        (SplitMax, 0x128, "TPM_PT_SPLIT_MAX"),
        (TotalCommands, 0x129, "TPM_PT_TOTAL_COMMANDS"),
        (LibraryCommands, 0x12A, "TPM_PT_LIBRARY_COMMANDS"),
        (VendorCommands, 0x12B, "TPM_PT_VENDOR_COMMANDS"),
        (NvBufferMax, 0x12C, "TPM_PT_NV_BUFFER_MAX"),
        (Modes, 0x12D, "TPM_PT_MODES"),
        (MaxCapBuffer, 0x12E, "TPM_PT_MAX_CAP_BUFFER"),
        (Permanent, 0x200, "TPM_PT_PERMANENT"),
        (StartupClear, 0x201, "TPM_PT_STARTUP_CLEAR"),
        (HrNvIndex, 0x202, "TPM_PT_HR_NV_INDEX"),
        (HrLoaded, 0x203, "TPM_PT_HR_LOADED"),
        (HrLoadedAvail, 0x204, "TPM_PT_HR_LOADED_AVAIL"),
        (HrActive, 0x205, "TPM_PT_HR_ACTIVE"),
        (HrActiveAvail, 0x206, "TPM_PT_HR_ACTIVE_AVAIL"),
        (HrTransientAvail, 0x207, "TPM_PT_HR_TRANSIENT_AVAIL"),
        (HrPersistent, 0x208, "TPM_PT_HR_PERSISTENT"),
        (HrPersistentAvail, 0x209, "TPM_PT_HR_PERSISTENT_AVAIL"),
        (NvCounters, 0x20A, "TPM_PT_NV_COUNTERS"),
        (NvCountersAvail, 0x20B, "TPM_PT_NV_COUNTERS_AVAIL"),
        (AlgorithmSet, 0x20C, "TPM_PT_ALGORITHM_SET"),
        (LoadedCurves, 0x20D, "TPM_PT_LOADED_CURVES"),
        (LockoutCounter, 0x20E, "TPM_PT_LOCKOUT_COUNTER"),
        (MaxAuthFail, 0x20F, "TPM_PT_MAX_AUTH_FAIL"),
        (LockoutInterval, 0x210, "TPM_PT_LOCKOUT_INTERVAL"),
        (LockoutRecovery, 0x211, "TPM_PT_LOCKOUT_RECOVERY"),
        (NvWriteRecovery, 0x212, "TPM_PT_NV_WRITE_RECOVERY"),
        (AuditCounter0, 0x213, "TPM_PT_AUDIT_COUNTER_0"),
        (AuditCounter1, 0x214, "TPM_PT_AUDIT_COUNTER_1"),
    }
}

tpm_enum! {
    /// Permanent handles (`TPM_RH`).
    #[derive(Debug, Default, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmRh(TpmUint32) {
        (Srk, 0x4000_0000, "TPM_RH_SRK"),
        (Owner, 0x4000_0001, "TPM_RH_OWNER"),
        (Revoke, 0x4000_0002, "TPM_RH_REVOKE"),
        (Transport, 0x4000_0003, "TPM_RH_TRANSPORT"),
        (Operator, 0x4000_0004, "TPM_RH_OPERATOR"),
        (Admin, 0x4000_0005, "TPM_RH_ADMIN"),
        (Ek, 0x4000_0006, "TPM_RH_EK"),
        #[default]
        (Null, 0x4000_0007, "TPM_RH_NULL"),
        (Unassigned, 0x4000_0008, "TPM_RH_UNASSIGNED"),
        (Pw, 0x4000_0009, "TPM_RS_PW"),
        (Lockout, 0x4000_000A, "TPM_RH_LOCKOUT"),
        (Endorsement, 0x4000_000B, "TPM_RH_ENDORSEMENT"),
        (Platform, 0x4000_000C, "TPM_RH_PLATFORM"),
        (PlatformNv, 0x4000_000D, "TPM_RH_PLATFORM_NV"),
        (FwOwner, 0x4000_0140, "TPM_RH_FW_OWNER"),
        (FwEndorsement, 0x4000_0141, "TPM_RH_FW_ENDORSEMENT"),
        (FwPlatform, 0x4000_0142, "TPM_RH_FW_PLATFORM"),
        (FwNull, 0x4000_0143, "TPM_RH_FW_NULL"),
        (SvnOwnerBase, 0x4001_0000, "TPM_RH_SVN_OWNER_BASE"),
        (SvnEndorsementBase, 0x4002_0000, "TPM_RH_SVN_ENDORSEMENT_BASE"),
        (SvnPlatformBase, 0x4003_0000, "TPM_RH_SVN_PLATFORM_BASE"),
        (SvnNullBase, 0x4004_0000, "TPM_RH_SVN_NULL_BASE"),
    }
}

tpm_enum! {
    /// Session types for `TPM2_StartAuthSession` (`TPM_SE`).
    #[derive(Debug, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmSe(TpmUint8) {
        (Hmac, 0x00, "TPM_SE_HMAC"),
        (Policy, 0x01, "TPM_SE_POLICY"),
        (Trial, 0x03, "TPM_SE_TRIAL"),
    }
}

tpm_enum! {
    /// Structure tags (`TPM_ST`).
    #[derive(Debug, PartialEq, Eq, Copy, Clone, Default, Hash)]
    pub enum TpmSt(TpmUint16) {
        (RspCommand, 0x00C4, "TPM_ST_RSP_COMMAND"),
        #[default]
        (Null, 0x8000, "TPM_ST_NULL"),
        (NoSessions, 0x8001, "TPM_ST_NO_SESSIONS"),
        (Sessions, 0x8002, "TPM_ST_SESSIONS"),
        (AttestNv, 0x8014, "TPM_ST_ATTEST_NV"),
        (AttestCommandAudit, 0x8015, "TPM_ST_ATTEST_COMMAND_AUDIT"),
        (AttestSessionAudit, 0x8016, "TPM_ST_ATTEST_SESSION_AUDIT"),
        (AttestCertify, 0x8017, "TPM_ST_ATTEST_CERTIFY"),
        (AttestQuote, 0x8018, "TPM_ST_ATTEST_QUOTE"),
        (AttestTime, 0x8019, "TPM_ST_ATTEST_TIME"),
        (AttestCreation, 0x801A, "TPM_ST_ATTEST_CREATION"),
        (AttestNvDigest, 0x801C, "TPM_ST_ATTEST_NV_DIGEST"),
        (Creation, 0x8021, "TPM_ST_CREATION"),
        (Verified, 0x8022, "TPM_ST_VERIFIED"),
        (AuthSecret, 0x8023, "TPM_ST_AUTH_SECRET"),
        (HashCheck, 0x8024, "TPM_ST_HASHCHECK"),
        (AuthSigned, 0x8025, "TPM_ST_AUTH_SIGNED"),
        (MessageVerified, 0x8026, "TPM_ST_MESSAGE_VERIFIED"),
        (DigestVerified, 0x8027, "TPM_ST_DIGEST_VERIFIED"),
    }
}

tpm_enum! {
    /// Startup and shutdown types (`TPM_SU`).
    #[derive(Debug, PartialEq, Eq, Copy, Clone, Hash)]
    pub enum TpmSu(TpmUint16) {
        (Clear, 0x0000, "TPM_SU_CLEAR"),
        (State, 0x0001, "TPM_SU_STATE"),
    }
}
