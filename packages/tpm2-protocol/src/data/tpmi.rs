// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy

use crate::{
    basic::TpmHandle,
    data::{TpmAlgId, TpmSt},
    tpm_bool, tpm_enum,
};

tpm_bool! {
    /// A boolean encoded as one byte (`TPMI_YES_NO`).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct TpmiYesNo(bool);
}

tpm_enum! {
    /// Key exchange schemes for `TPM2_ZGen_2Phase` (`TPMI_ECC_KEY_EXCHANGE`).
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Copy, Clone, Hash, Default)]
    pub enum TpmiEccKeyExchange(TpmUint16) {
        #[default]
        (None, 0x0000, "TPM_ECC_NONE"),
        (Ecdh, 0x0019, "TPM_ALG_ECDH"),
        (Ecmqv, 0x001D, "TPM_ALG_ECMQV"),
        (Sm2, 0x001B, "TPM_ALG_SM2"),
    }
}

/// A hash algorithm (`TPMI_ALG_HASH`).
pub type TpmiAlgHash = TpmAlgId;
/// A symmetric algorithm for parent objects (`TPMI_ALG_SYM_OBJECT`).
pub type TpmiAlgSymObject = TpmAlgId;
/// A command tag (`TPMI_ST_COMMAND_TAG`).
pub type TpmiStCommandTag = TpmSt;

/// A transient or persistent object handle (`TPMI_DH_OBJECT`).
pub type TpmiDhObject = TpmHandle;
/// A parent handle (`TPMI_DH_PARENT`).
pub type TpmiDhParent = TpmHandle;
/// A PCR handle (`TPMI_DH_PCR`).
pub type TpmiDhPcr = TpmHandle;
/// An authorization session handle (`TPMI_SH_AUTH_SESSION`).
pub type TpmiShAuthSession = TpmHandle;
/// A hierarchy handle (`TPMI_RH_HIERARCHY`).
pub type TpmiRhHierarchy = TpmHandle;
/// An NV index handle with extended attributes (`TPMI_RH_NV_EXP_INDEX`).
pub type TpmiRhNvExpIndex = TpmHandle;
