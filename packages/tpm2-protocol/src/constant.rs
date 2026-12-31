// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

/// Capacity of `TPM2B_MAX_BUFFER`.
pub const MAX_BUFFER_SIZE: usize = 1024;
/// Size of the largest supported digest (SHA-512).
pub const MAX_DIGEST_SIZE: usize = 64;
/// `sizeof(TPMT_HA)`: a `TPM_ALG_ID` selector plus the largest digest. This is
/// the capacity Part 2 assigns to `TPM2B_DATA`.
pub const MAX_DATA_SIZE: usize = MAX_DIGEST_SIZE + 2;
/// Size of the largest supported ECC coordinate (NIST P-521).
pub const MAX_ECC_KEY_BYTES: usize = 66;
/// Capacity of `TPM2B_EVENT`.
pub const MAX_EVENT_SIZE: usize = 1024;
/// Upper bound on the number of handles in a command or response.
pub const MAX_HANDLES: usize = 8;
/// Largest KEM ciphertext (ML-KEM-1024, TCG Part 2, Table 205).
pub const MAX_KEM_CIPHERTEXT_SIZE: usize = 1568;
/// Capacity of `TPM2B_MAX_NV_BUFFER`.
pub const MAX_NV_BUFFER_SIZE: usize = 1024;
/// Capacity of `TPM2B_PRIVATE`.
pub const MAX_PRIVATE_SIZE: usize = 1408;
/// Size of the largest supported RSA modulus (4096 bits).
pub const MAX_RSA_KEY_BYTES: usize = 512;
/// Capacity of `TPM2B_SENSITIVE_DATA`.
pub const MAX_SENSITIVE_DATA: usize = 256;
/// Upper bound on the number of authorization sessions in a command or
/// response.
pub const MAX_SESSIONS: usize = 8;
/// Largest shared secret for DHKEM (RFC 9180, Table 2) or ML-KEM.
pub const MAX_SHARED_SECRET_SIZE: usize = 64;
/// Signature context capacity, including the 255-byte ML-DSA context.
pub const MAX_SIGNATURE_CTX_SIZE: usize = 255;
/// Largest encoded `EdDSA` R value (Ed448).
pub const MAX_SIGNATURE_HINT_SIZE: usize = 57;
/// Size of the largest supported symmetric key (AES-256).
pub const MAX_SYM_KEY_BYTES: usize = 32;
/// Magic value at the start of [`TpmsAttest`](crate::data::TpmsAttest).
pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
/// Frame buffer size used by `tpm2-device` and `tpm2-service`, in bytes.
/// Frame casts check the length in the header against the supplied slice;
/// they do not enforce this limit.
pub const TPM_MAX_COMMAND_SIZE: usize = 4096;
/// Size of the largest PCR selection bitmap, which covers PCRs 0 to 31.
pub const TPM_PCR_SELECT_MAX: u8 = 4;
