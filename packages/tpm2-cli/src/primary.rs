// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use tpm2_protocol::{
    basic::{TpmHandle, TpmUint16},
    data::{
        Tpm2bDigest, Tpm2bPublic, TpmAlgId, TpmEccCurve, TpmRh, TpmaObject, TpmsEccParms,
        TpmsEccPoint, TpmtEccScheme, TpmtKdfScheme, TpmtPublic, TpmtSymDefObject, TpmuPublicId,
        TpmuPublicParms, TpmuSymKeyBits, TpmuSymMode,
    },
    frame::TpmCreatePrimaryCommand,
};

/// Returns the default symmetric parameters (AES-128-CFB) used to wrap the
/// sensitive area of storage and sealed objects.
#[must_use]
pub fn default_symmetric() -> TpmtSymDefObject {
    TpmtSymDefObject {
        algorithm: TpmAlgId::Aes,
        key_bits: TpmuSymKeyBits::Aes(TpmUint16::from(128)),
        mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
    }
}

/// Returns the TCG H-2 ECC NIST P-256 storage primary template.
///
/// [`storage_primary_command`] uses this SHA-256 template with AES-128-CFB
/// to recreate an ECC storage parent under a hierarchy. It does not describe
/// the RSA primary selected by the `TPMKey` `rsaParent` flag.
#[must_use]
pub fn storage_primary_template() -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::Ecc,
        name_alg: TpmAlgId::Sha256,
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parameters: TpmuPublicParms::Ecc(TpmsEccParms {
            symmetric: default_symmetric(),
            scheme: TpmtEccScheme::default(),
            curve_id: TpmEccCurve::NistP256,
            kdf: TpmtKdfScheme::default(),
        }),
        unique: TpmuPublicId::Ecc(TpmsEccPoint::default()),
    }
}

/// Builds a `TPM2_CreatePrimary` command for the storage primary of a hierarchy.
#[must_use]
pub fn storage_primary_command(hierarchy: TpmRh) -> TpmCreatePrimaryCommand {
    TpmCreatePrimaryCommand {
        handles: [TpmHandle::new(hierarchy.value())],
        in_public: Tpm2bPublic {
            inner: storage_primary_template(),
        },
        ..Default::default()
    }
}
