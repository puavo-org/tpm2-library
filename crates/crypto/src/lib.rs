// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Compute TPM 2.0 Names, digests, HMACs and derived keys with OpenSSL or AWS-LC.
//!
//! # Digests
//!
//! [`TpmHash`] hashes a sequence of buffers in order, without separators or
//! length fields. [`TpmHash::digest_into`] writes to a caller buffer and
//! returns the number of bytes written, [`TpmHash::digest_tpm2b`] returns a
//! `TPM2B_DIGEST` and [`TpmHash::digest`] a `Vec<u8>`.
//!
//! ```
//! use tpm2_crypto::{TpmCryptoError, TpmHash};
//!
//! fn main() -> Result<(), TpmCryptoError> {
//!     let hash = TpmHash::Sha256;
//!     let digest = hash.digest_tpm2b(&[b"abc"])?;
//!     let mut bytes = [0; 32];
//!     let n = hash.digest_into(&[b"a", b"bc"], &mut bytes)?;
//!     assert_eq!(digest.as_ref(), &bytes[..n]);
//!     Ok(())
//! }
//! ```
//!
//! The three SHAKE256 selectors produce 24, 32 and 64 bytes. Digests and
//! `KDFe` use the selected size. HMAC, `KDFa` and RSA-OAEP reject SHAKE.
//!
//! # Names
//!
//! [`tpm_make_name`] prepends the two-byte `nameAlg` to the hash of the
//! marshaled `TPMT_PUBLIC`, excluding the `TPM2B_PUBLIC` length. A SHA-256
//! Name is 34 bytes. Compare the Name of a loaded object with a trusted value
//! before authorizing it, because a reload may reassign its handle.
//! [`TpmPublicTemplate`] describes a public area for creation or import. A
//! creation template lacks the generated public key, so compute the Name from
//! the public area that the TPM returns.
//!
//! # HMACs and key derivation
//!
//! [`TpmHash::hmac_into`] writes a tag to a caller buffer and
//! [`TpmHash::hmac_verify`] compares one in constant time.
//! [`TpmHash::kdfa_into`] and [`TpmHash::kdfe_into`] take the key size in bits
//! and return the number of bytes written. A 16-byte AES key and a 16-byte
//! initialization vector take 256 bits. `KDFa` requires a nonempty HMAC key.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

#[cfg(any(
    not(any(feature = "openssl", feature = "aws-lc", feature = "aws-lc-fips")),
    all(feature = "openssl", any(feature = "aws-lc", feature = "aws-lc-fips")),
    all(feature = "aws-lc", feature = "aws-lc-fips"),
))]
compile_error!("select exactly one crypto backend: openssl, aws-lc or aws-lc-fips");

mod ecc;
mod error;
mod hash;
mod rsa;
mod template;

pub use ecc::{TpmEccExternalKey, TpmEllipticCurve};
pub use error::{TpmCryptoError, TpmPublicAreaField};
pub use hash::{TpmHash, TpmHasher};
pub use rsa::TpmRsaExternalKey;
pub use template::TpmPublicTemplate;

/// `KDFa`/`KDFe` label for the outer wrapping seed of a `TPM2_Duplicate` /
/// `TPM2_Import` exchange. Used internally by this crate; exported for callers
/// assembling those command flows.
pub const KDF_LABEL_DUPLICATE: &[u8] = b"DUPLICATE";

/// `KDFa` label for the HMAC integrity key protecting a duplication blob.
/// Exported for callers assembling `TPM2_Import` / `TPM2_Duplicate` flows.
pub const KDF_LABEL_INTEGRITY: &[u8] = b"INTEGRITY";

/// `KDFa` label for the symmetric storage key wrapping a child object's
/// sensitive area. Exported for callers assembling `TPM2_Import` /
/// `TPM2_Duplicate` flows.
pub const KDF_LABEL_STORAGE: &[u8] = b"STORAGE";

/// Trait for cryptographic public keys.
pub trait TpmExternalKey
where
    Self: Sized,
{
    /// Type holding the sensitive private component.
    type Sensitive;

    /// Parses a DER-encoded private key.
    ///
    /// Returns the public key structure and the sensitive private component.
    ///
    /// # Errors
    ///
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    fn from_der(bytes: &[u8]) -> Result<(Self, Self::Sensitive), TpmCryptoError>;

    /// Builds the public area using the template's object attributes,
    /// Name algorithm, and symmetric parameters.
    fn to_public(&self, template: &TpmPublicTemplate) -> tpm2_protocol::data::TpmtPublic;

    /// Generates a seed and its encrypted form (`inSymSeed`) for `TPM2_Import`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::Marshal`] or [`TpmCryptoError::Unmarshal`]
    /// if a TPM value cannot be encoded or decoded, or
    /// [`TpmCryptoError::Openssl`] if a cryptographic operation fails.
    fn to_seed(
        &self,
        name_alg: TpmHash,
    ) -> Result<
        (
            tpm2_protocol::data::Tpm2bDigest,
            tpm2_protocol::data::Tpm2bEncryptedSecret,
        ),
        TpmCryptoError,
    >;
}

/// A size-checked private key component that is zeroized on drop.
pub struct TpmPrivateComponent<const N: usize>(zeroize::Zeroizing<Vec<u8>>);

impl<const N: usize> AsRef<[u8]> for TpmPrivateComponent<N> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl<const N: usize> std::fmt::Debug for TpmPrivateComponent<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmPrivateComponent")
            .finish_non_exhaustive()
    }
}

fn private_component<const N: usize>(
    value: &openssl::bn::BigNumRef,
) -> Result<TpmPrivateComponent<N>, TpmCryptoError> {
    // Round up without the signed addition in `BigNumRef::num_bytes`.
    let len = value.num_bits().cast_unsigned().div_ceil(8) as usize;
    let max = N.min(usize::from(u16::MAX));
    if len > max {
        return Err(TpmCryptoError::InvalidPrivateKeySize { len, max });
    }

    Ok(TpmPrivateComponent(zeroize::Zeroizing::new(value.to_vec())))
}

/// Computes an object's Name from its public area.
///
/// The Name consists of the big-endian hash algorithm identifier followed
/// by the digest of the marshaled public area.
///
/// # Errors
///
/// Returns [`TpmCryptoError::InvalidHash`] for an unsupported Name algorithm,
/// [`TpmCryptoError::Marshal`] if the public area cannot be encoded,
/// [`TpmCryptoError::Openssl`] if hashing fails, or
/// [`TpmCryptoError::Unmarshal`] if the result does not fit in a Name.
pub fn tpm_make_name(
    public: &tpm2_protocol::data::TpmtPublic,
) -> Result<tpm2_protocol::data::Tpm2bName, TpmCryptoError> {
    use tpm2_protocol::{TpmMarshal, TpmSized};

    let name_alg = TpmHash::try_from(public.name_alg)?;
    let alg_bytes = public.name_alg.value().to_be_bytes();

    let mut public_bytes = [0u8; tpm2_protocol::data::TpmtPublic::SIZE];
    let mut writer = tpm2_protocol::TpmWriter::new(&mut public_bytes);
    public
        .marshal(&mut writer)
        .map_err(TpmCryptoError::Marshal)?;

    let mut name = [0u8; tpm2_protocol::constant::MAX_DIGEST_SIZE + 2];
    let (prefix, digest) = name.split_at_mut(alg_bytes.len());
    prefix.copy_from_slice(&alg_bytes);
    let digest_len = name_alg.digest_into(&[writer.as_bytes()], digest)?;
    tpm2_protocol::data::Tpm2bName::try_from(&name[..alg_bytes.len() + digest_len])
        .map_err(TpmCryptoError::Unmarshal)
}
