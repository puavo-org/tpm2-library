// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Compute TPM 2.0 Names, digests, HMACs and keys with OpenSSL or AWS-LC.
//!
//! Select exactly one Cargo feature: `openssl` (default), `aws-lc` or
//! `aws-lc-fips`. Disable defaults on other TPM dependencies when switching
//! backends. Only `openssl` exposes `TpmHash::Sm3_256`.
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
//! [`TpmPublicArea::name`] prepends the two-byte `nameAlg` to the hash of
//! the marshaled `TPMT_PUBLIC` or `TPMS_NV_PUBLIC`, excluding the size prefix.
//! A SHA-256 Name is 34 bytes. Compare the Name of a loaded object with a
//! trusted value before authorizing it: reloading can change its handle.
//!
//! [`TpmPublicTemplate`] describes a public area for creation or import. A
//! creation template lacks the generated public key, so compute the Name from
//! the public area that the TPM returns.
//!
//! # HMACs and key derivation
//!
//! [`TpmHash::hmac_into`] writes a tag to a caller buffer and
//! [`TpmHash::hmac_verify`] requires a full-length tag and compares tags of
//! equal length in constant time.
//!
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
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    data::{Tpm2bName, TpmAlgId, TpmsNvPublic, TpmtPublic},
};

/// `KDFe` label for deriving the duplication seed with an ECC parent.
pub const KDF_LABEL_DUPLICATE: &[u8] = b"DUPLICATE";

/// `KDFa` label for the HMAC integrity key protecting a duplication blob.
pub const KDF_LABEL_INTEGRITY: &[u8] = b"INTEGRITY";

/// `KDFa` label for the symmetric key wrapping a child object's sensitive area.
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
    /// Returns an error if libcrypto cannot decode the requested key type or
    /// the key components cannot be represented by this implementation.
    fn from_der(bytes: &[u8]) -> Result<(Self, Self::Sensitive), TpmCryptoError>;

    /// Builds the public area using the template's object attributes,
    /// Name algorithm, and symmetric parameters.
    fn to_public(&self, template: &TpmPublicTemplate) -> tpm2_protocol::data::TpmtPublic;

    /// Generates a seed and its encrypted form (`inSymSeed`) for `TPM2_Import`.
    ///
    /// # Errors
    ///
    /// Returns an error if the algorithm is unsupported, the TPM values cannot
    /// be encoded or the cryptographic operation fails. RSA-OAEP requires a
    /// fixed-output digest.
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
pub struct TpmPrivateComponent<const N: usize> {
    bytes: zeroize::Zeroizing<[u8; N]>,
    len: usize,
}

impl<const N: usize> AsRef<[u8]> for TpmPrivateComponent<N> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl<const N: usize> std::fmt::Debug for TpmPrivateComponent<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmPrivateComponent")
            .finish_non_exhaustive()
    }
}

impl<const N: usize> TryFrom<&openssl::bn::BigNumRef> for TpmPrivateComponent<N> {
    type Error = TpmCryptoError;

    fn try_from(value: &openssl::bn::BigNumRef) -> Result<Self, Self::Error> {
        let raw = zeroize::Zeroizing::new(value.to_vec());
        let len = raw.len();
        let max = N.min(usize::from(u16::MAX));
        if len > max {
            return Err(TpmCryptoError::InvalidPrivateKeySize { len, max });
        }

        let mut bytes = zeroize::Zeroizing::new([0; N]);
        bytes[..len].copy_from_slice(&raw);
        Ok(Self { bytes, len })
    }
}

/// A TPM object or NV public area whose Name covers its wire encoding.
pub trait TpmPublicArea: TpmMarshal {
    /// Returns the public area's Name algorithm.
    fn name_alg(&self) -> TpmAlgId;

    /// Prepends the big-endian Name algorithm identifier to the digest of
    /// the marshaled public area, excluding the enclosing `TPM2B` size.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::InvalidHash`] for an unsupported Name algorithm,
    /// [`TpmCryptoError::Marshal`] if the public area cannot be encoded,
    /// [`TpmCryptoError::Openssl`] if hashing fails, or
    /// [`TpmCryptoError::Unmarshal`] if the result does not fit in a Name.
    fn name(&self) -> Result<Tpm2bName, TpmCryptoError> {
        const _: () = assert!(TpmtPublic::SIZE >= TpmsNvPublic::SIZE);
        let alg = self.name_alg();
        let hash = TpmHash::try_from(alg)?;
        let mut public = [0; TpmtPublic::SIZE];
        let mut writer = TpmWriter::new(&mut public);
        self.marshal(&mut writer).map_err(TpmCryptoError::Marshal)?;

        let mut name = [0; tpm2_protocol::constant::MAX_DIGEST_SIZE + 2];
        let prefix = alg.value().to_be_bytes();
        let (id, digest) = name.split_at_mut(prefix.len());
        id.copy_from_slice(&prefix);
        let len = hash.digest_into(&[writer.as_bytes()], digest)?;
        Tpm2bName::try_from(&name[..prefix.len() + len]).map_err(TpmCryptoError::Unmarshal)
    }
}

impl TpmPublicArea for TpmtPublic {
    fn name_alg(&self) -> TpmAlgId {
        self.name_alg
    }
}

impl TpmPublicArea for TpmsNvPublic {
    fn name_alg(&self) -> TpmAlgId {
        self.name_alg
    }
}

/// Computes an object's Name from its public area.
///
/// # Errors
///
/// See [`TpmPublicArea::name`].
pub fn tpm_make_name(public: &TpmtPublic) -> Result<Tpm2bName, TpmCryptoError> {
    public.name()
}
