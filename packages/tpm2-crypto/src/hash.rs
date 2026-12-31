// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! TPM 2.0 hash algorithms and cryptographic operations.

use crate::TpmCryptoError;
use openssl::{
    hash::MessageDigest,
    md::{Md, MdRef},
    md_ctx::MdCtx,
    memcmp,
    pkey::PKey,
    sign::Signer,
};
use strum::{Display, EnumString};
use tpm2_protocol::{
    constant::MAX_DIGEST_SIZE,
    data::{Tpm2bDigest, TpmAlgId},
};
use zeroize::{Zeroize, Zeroizing};

/// TPM 2.0 hash algorithms with a fixed digest size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumString, Display)]
#[strum(serialize_all = "kebab-case")]
#[non_exhaustive]
pub enum TpmHash {
    /// SHA-1, 20 bytes.
    Sha1,
    /// SHA-256, 32 bytes.
    Sha256,
    /// SHA-384, 48 bytes.
    Sha384,
    /// SHA-512, 64 bytes.
    Sha512,
    /// SM3, 32 bytes.
    #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
    Sm3_256,
    /// SHA3-256, 32 bytes.
    Sha3_256,
    /// SHA3-384, 48 bytes.
    Sha3_384,
    /// SHA3-512, 64 bytes.
    Sha3_512,
    /// SHAKE256 with 24 bytes of output.
    Shake256_192,
    /// SHAKE256 with 32 bytes of output.
    Shake256_256,
    /// SHAKE256 with 64 bytes of output.
    Shake256_512,
}

impl TryFrom<TpmAlgId> for TpmHash {
    type Error = TpmCryptoError;

    fn try_from(alg: TpmAlgId) -> Result<Self, Self::Error> {
        match alg {
            TpmAlgId::Sha1 => Ok(Self::Sha1),
            TpmAlgId::Sha256 => Ok(Self::Sha256),
            TpmAlgId::Sha384 => Ok(Self::Sha384),
            TpmAlgId::Sha512 => Ok(Self::Sha512),
            #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
            TpmAlgId::Sm3_256 => Ok(Self::Sm3_256),
            TpmAlgId::Sha3_256 => Ok(Self::Sha3_256),
            TpmAlgId::Sha3_384 => Ok(Self::Sha3_384),
            TpmAlgId::Sha3_512 => Ok(Self::Sha3_512),
            TpmAlgId::Shake256_192 => Ok(Self::Shake256_192),
            TpmAlgId::Shake256_256 => Ok(Self::Shake256_256),
            TpmAlgId::Shake256_512 => Ok(Self::Shake256_512),
            _ => Err(TpmCryptoError::InvalidHash(alg)),
        }
    }
}

impl From<TpmHash> for TpmAlgId {
    fn from(alg: TpmHash) -> Self {
        match alg {
            TpmHash::Sha1 => Self::Sha1,
            TpmHash::Sha256 => Self::Sha256,
            TpmHash::Sha384 => Self::Sha384,
            TpmHash::Sha512 => Self::Sha512,
            #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
            TpmHash::Sm3_256 => Self::Sm3_256,
            TpmHash::Sha3_256 => Self::Sha3_256,
            TpmHash::Sha3_384 => Self::Sha3_384,
            TpmHash::Sha3_512 => Self::Sha3_512,
            TpmHash::Shake256_192 => Self::Shake256_192,
            TpmHash::Shake256_256 => Self::Shake256_256,
            TpmHash::Shake256_512 => Self::Shake256_512,
        }
    }
}

/// Selects the OpenSSL primitive. For SHAKE, [`TpmHash::size`] specifies
/// the output length separately.
impl From<TpmHash> for MessageDigest {
    fn from(alg: TpmHash) -> Self {
        match alg {
            TpmHash::Sha1 => MessageDigest::sha1(),
            TpmHash::Sha256 => MessageDigest::sha256(),
            TpmHash::Sha384 => MessageDigest::sha384(),
            TpmHash::Sha512 => MessageDigest::sha512(),
            #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
            TpmHash::Sm3_256 => MessageDigest::sm3(),
            TpmHash::Sha3_256 => MessageDigest::sha3_256(),
            TpmHash::Sha3_384 => MessageDigest::sha3_384(),
            TpmHash::Sha3_512 => MessageDigest::sha3_512(),
            TpmHash::Shake256_192 | TpmHash::Shake256_256 | TpmHash::Shake256_512 => {
                MessageDigest::shake_256()
            }
        }
    }
}

/// An incremental digest started by [`TpmHash::hasher`].
pub struct TpmHasher {
    algorithm: TpmHash,
    context: MdCtx,
}

impl TpmHasher {
    /// Adds the next chunk to the digest.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::Openssl`] if libcrypto rejects the update.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), TpmCryptoError> {
        self.context
            .digest_update(chunk)
            .map_err(TpmCryptoError::Openssl)
    }

    /// Consumes the hasher and returns the digest as a `TPM2B_DIGEST`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::Openssl`] if finalization fails or
    /// [`TpmCryptoError::Marshal`] if the digest does not fit.
    pub fn finish(mut self) -> Result<Tpm2bDigest, TpmCryptoError> {
        let mut bytes = [0; MAX_DIGEST_SIZE];
        let len = self.algorithm.finalize(&mut self.context, &mut bytes)?;
        Tpm2bDigest::try_from(&bytes[..len]).map_err(TpmCryptoError::Marshal)
    }
}

impl TpmHash {
    /// Returns the digest length in bytes, including for SHAKE selectors.
    #[must_use]
    pub fn size(&self) -> usize {
        self.xof_size()
            .unwrap_or_else(|| MessageDigest::from(*self).size())
    }

    const fn xof_size(self) -> Option<usize> {
        match self {
            Self::Shake256_192 => Some(24),
            Self::Shake256_256 => Some(32),
            Self::Shake256_512 => Some(64),
            _ => None,
        }
    }

    pub(crate) fn fixed_md(self) -> Result<MessageDigest, TpmCryptoError> {
        if self.xof_size().is_some() {
            return Err(TpmCryptoError::InvalidHash(self.into()));
        }
        Ok(self.into())
    }

    fn md(self) -> Result<&'static MdRef, TpmCryptoError> {
        let nid = MessageDigest::from(self).type_();
        Md::from_nid(nid).ok_or(TpmCryptoError::InvalidMessageDigestNid(nid))
    }

    fn finalize(self, context: &mut MdCtx, output: &mut [u8]) -> Result<usize, TpmCryptoError> {
        if let Some(len) = self.xof_size() {
            context.digest_final_xof(&mut output[..len])?;
            Ok(len)
        } else {
            context
                .digest_final(output)
                .map_err(TpmCryptoError::Openssl)
        }
    }

    /// Starts an incremental digest with this algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::InvalidMessageDigestNid`] if the digest is
    /// unavailable or [`TpmCryptoError::Openssl`] if initialization fails.
    pub fn hasher(self) -> Result<TpmHasher, TpmCryptoError> {
        let mut context = MdCtx::new()?;
        context.digest_init(self.md()?)?;
        Ok(TpmHasher {
            algorithm: self,
            context,
        })
    }

    fn hash_chunks(self, chunks: &[&[u8]]) -> Result<TpmHasher, TpmCryptoError> {
        let mut hasher = self.hasher()?;
        for chunk in chunks {
            hasher.update(chunk)?;
        }
        Ok(hasher)
    }

    /// Computes a cryptographic digest over a series of data chunks.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::InvalidMessageDigestNid`] when the digest
    /// is unavailable.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn digest(&self, data_chunks: &[&[u8]]) -> Result<Vec<u8>, TpmCryptoError> {
        let mut digest = vec![0; self.size()];
        let len = self.digest_into(data_chunks, &mut digest)?;
        digest.truncate(len);
        Ok(digest)
    }

    /// Hashes the chunks directly into a bounded TPM digest.
    ///
    /// # Errors
    ///
    /// Propagates hashing errors and returns [`TpmCryptoError::Marshal`] if
    /// the digest does not fit in a `TPM2B_DIGEST`.
    pub fn digest_tpm2b(&self, chunks: &[&[u8]]) -> Result<Tpm2bDigest, TpmCryptoError> {
        self.hash_chunks(chunks)?.finish()
    }

    /// Computes a cryptographic digest into `output`.
    ///
    /// Returns the number of bytes written to `output`.
    ///
    /// # Errors
    ///
    /// Returns [`BufferTooSmall`](crate::TpmCryptoError::BufferTooSmall) when
    /// `output` is too small for the digest.
    /// Returns [`TpmCryptoError::InvalidMessageDigestNid`] if the digest is
    /// unavailable.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn digest_into(
        &self,
        data_chunks: &[&[u8]],
        output: &mut [u8],
    ) -> Result<usize, TpmCryptoError> {
        check_output_len(output, self.size())?;
        let mut hasher = self.hash_chunks(data_chunks)?;
        self.finalize(&mut hasher.context, output)
    }

    /// Computes an HMAC digest over a series of data chunks.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::InvalidHash`] for SHAKE algorithms or
    /// [`TpmCryptoError::MissingKey`] for an empty key.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn hmac(&self, key: &[u8], data_chunks: &[&[u8]]) -> Result<Vec<u8>, TpmCryptoError> {
        let mut hmac = vec![0; self.size()];
        let len = self.hmac_into(key, data_chunks, &mut hmac)?;
        hmac.truncate(len);
        Ok(hmac)
    }

    /// Computes an HMAC digest into `output`.
    ///
    /// Returns the number of bytes written to `output`.
    ///
    /// # Errors
    ///
    /// Returns [`BufferTooSmall`](crate::TpmCryptoError::BufferTooSmall) when
    /// `output` is too small for the HMAC digest.
    /// Returns [`TpmCryptoError::InvalidHash`] for SHAKE algorithms.
    /// Returns [`MissingKey`](crate::TpmCryptoError::MissingKey) when the
    /// provided key is empty.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn hmac_into(
        &self,
        key: &[u8],
        data_chunks: &[&[u8]],
        output: &mut [u8],
    ) -> Result<usize, TpmCryptoError> {
        if key.is_empty() {
            return Err(TpmCryptoError::MissingKey);
        }
        let md = self.fixed_md()?;
        let key = PKey::hmac(key)?;
        let mut signer = Signer::new(md, &key)?;
        for chunk in data_chunks {
            signer.update(chunk)?;
        }
        let len = signer.len()?;
        check_output_len(output, len)?;
        Ok(signer.sign(&mut output[..len])?)
    }

    /// Checks the full HMAC tag over the concatenated chunks. A truncated
    /// tag fails even if its bytes match the start of the expected tag.
    ///
    /// # Errors
    ///
    /// Returns [`MacMismatch`](crate::TpmCryptoError::MacMismatch)
    /// when the HMAC does not match the expected value.
    /// Returns [`TpmCryptoError::InvalidHash`] for SHAKE algorithms or
    /// [`TpmCryptoError::MissingKey`] for an empty key.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn hmac_verify(
        &self,
        key: &[u8],
        data_chunks: &[&[u8]],
        signature: &[u8],
    ) -> Result<(), TpmCryptoError> {
        let mut expected = Zeroizing::new([0; MAX_DIGEST_SIZE]);
        let len = self.hmac_into(key, data_chunks, &mut expected[..])?;
        if len == signature.len() && memcmp::eq(&expected[..len], signature) {
            Ok(())
        } else {
            Err(TpmCryptoError::MacMismatch)
        }
    }

    /// Implements the `KDFa` key derivation function from the TPM
    /// specification.
    ///
    /// The returned key material is zeroized on drop; use
    /// [`Self::kdfa_into`] to write directly into caller storage.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::InvalidHash`] for SHAKE algorithms or
    /// [`TpmCryptoError::MissingKey`] for an empty key.
    /// Returns [`InvalidKdfKeyBits`](crate::TpmCryptoError::InvalidKdfKeyBits)
    /// when `key_bits` does not fit in a TPM `UINT32`.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn kdfa(
        &self,
        hmac_key: &[u8],
        label: &[u8],
        context_a: &[u8],
        context_b: &[u8],
        key_bits: usize,
    ) -> Result<Zeroizing<Vec<u8>>, TpmCryptoError> {
        let (key_bytes, _) = checked_kdf_key_bits(key_bits)?;
        if hmac_key.is_empty() {
            return Err(TpmCryptoError::MissingKey);
        }
        let mut key_stream = Zeroizing::new(vec![0; key_bytes]);
        let len = self.kdfa_into(
            hmac_key,
            label,
            context_a,
            context_b,
            key_bits,
            &mut key_stream,
        )?;
        key_stream.truncate(len);
        Ok(key_stream)
    }

    /// Derives `key_bits` of material with `KDFa`, rounded up to whole bytes.
    /// A zero byte terminates `label` unless it already ends in zero.
    ///
    /// Returns the number of bytes written to `output`.
    /// On error, any prefix written by this call is zeroized; the rest of
    /// `output` is unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`BufferTooSmall`](crate::TpmCryptoError::BufferTooSmall) when
    /// `output` is too small for the requested key size.
    /// Returns [`TpmCryptoError::InvalidHash`] for SHAKE algorithms.
    /// Returns [`MissingKey`](crate::TpmCryptoError::MissingKey) when the
    /// provided key is empty.
    /// Returns [`InvalidKdfKeyBits`](crate::TpmCryptoError::InvalidKdfKeyBits)
    /// when `key_bits` does not fit in a TPM `UINT32`.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn kdfa_into(
        &self,
        hmac_key: &[u8],
        label: &[u8],
        context_a: &[u8],
        context_b: &[u8],
        key_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, TpmCryptoError> {
        if hmac_key.is_empty() {
            return Err(TpmCryptoError::MissingKey);
        }

        let (key_bytes, key_bits_bytes) = checked_kdf_key_bits(key_bits)?;
        check_output_len(output, key_bytes)?;

        let (label_data, terminator) = split_label_and_terminator(label);
        let md = self.fixed_md()?;
        let pkey = PKey::hmac(hmac_key)?;
        let block_len = self.size();

        fill_kdf_output(key_bytes, output, |counter, block| {
            let counter_bytes = counter.to_be_bytes();
            let hmac_payload = [
                counter_bytes.as_slice(),
                label_data,
                terminator,
                context_a,
                context_b,
                key_bits_bytes.as_slice(),
            ];

            let mut signer = Signer::new(md, &pkey)?;
            for chunk in &hmac_payload {
                signer.update(chunk)?;
            }
            Ok(signer.sign(&mut block[..block_len])?)
        })?;

        Ok(key_bytes)
    }

    /// Implements the `KDFe` key derivation function from SP 800-56A for ECDH.
    ///
    /// When `key_bits` is not a multiple of eight, the excess high-order bits
    /// of the first output octet are cleared.
    ///
    /// The returned key material is zeroized on drop; use
    /// [`Self::kdfe_into`] to write directly into caller storage.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::InvalidMessageDigestNid`] if the digest is unavailable.
    /// Returns [`InvalidKdfKeyBits`](crate::TpmCryptoError::InvalidKdfKeyBits)
    /// when `key_bits` does not fit in a TPM `UINT32`.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn kdfe(
        &self,
        z: &[u8],
        label: &[u8],
        context_u: &[u8],
        context_v: &[u8],
        key_bits: usize,
    ) -> Result<Zeroizing<Vec<u8>>, TpmCryptoError> {
        let (key_bytes, _) = checked_kdf_key_bits(key_bits)?;
        let mut key_stream = Zeroizing::new(vec![0; key_bytes]);
        let len = self.kdfe_into(z, label, context_u, context_v, key_bits, &mut key_stream)?;
        key_stream.truncate(len);
        Ok(key_stream)
    }

    /// Derives `key_bits` of material with `KDFe`, clearing unused high bits
    /// in the first byte. A zero byte terminates `label` unless it already
    /// ends in zero.
    ///
    /// Returns the number of bytes written to `output`.
    /// On error, any prefix written by this call is zeroized; the rest of
    /// `output` is unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`BufferTooSmall`](crate::TpmCryptoError::BufferTooSmall) when
    /// `output` is too small for the requested key size.
    /// Returns [`InvalidKdfKeyBits`](crate::TpmCryptoError::InvalidKdfKeyBits)
    /// when `key_bits` does not fit in a TPM `UINT32`.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn kdfe_into(
        &self,
        z: &[u8],
        label: &[u8],
        context_u: &[u8],
        context_v: &[u8],
        key_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, TpmCryptoError> {
        let (key_bytes, _) = checked_kdf_key_bits(key_bits)?;
        check_output_len(output, key_bytes)?;
        if key_bytes == 0 {
            return Ok(0);
        }

        let (label_data, terminator) = split_label_and_terminator(label);
        let md = self.md()?;
        let mut hasher = MdCtx::new()?;

        fill_kdf_output(key_bytes, output, |counter, block| {
            let counter_bytes = counter.to_be_bytes();
            let digest_payload = [
                &counter_bytes,
                z,
                label_data,
                terminator,
                context_u,
                context_v,
            ];

            hasher.digest_init(md)?;
            for chunk in &digest_payload {
                hasher.digest_update(chunk)?;
            }
            self.finalize(&mut hasher, block)
        })?;

        // As in the TCG reference implementation, the excess high-order bits
        // of the first octet are cleared when `key_bits` is not byte-aligned.
        if !key_bits.is_multiple_of(8) {
            output[0] &= (1u8 << (key_bits % 8)) - 1;
        }

        Ok(key_bytes)
    }
}

fn fill_kdf_output(
    key_bytes: usize,
    output: &mut [u8],
    mut derive_block: impl FnMut(u32, &mut [u8]) -> Result<usize, TpmCryptoError>,
) -> Result<(), TpmCryptoError> {
    let mut counter: u32 = 1;
    let mut block = Zeroizing::new([0; MAX_DIGEST_SIZE]);
    let mut offset = 0;

    while offset < key_bytes {
        let len =
            derive_block(counter, &mut block[..]).inspect_err(|_| output[..offset].zeroize())?;
        let remaining = key_bytes - offset;
        let to_take = remaining.min(len);
        output[offset..offset + to_take].copy_from_slice(&block[..to_take]);
        offset += to_take;
        counter += 1;
    }

    Ok(())
}

fn split_label_and_terminator(label: &[u8]) -> (&[u8], &[u8]) {
    if label.last() == Some(&0) {
        (label, &[][..])
    } else {
        (label, &[0u8][..])
    }
}

fn checked_kdf_key_bits(key_bits: usize) -> Result<(usize, [u8; 4]), TpmCryptoError> {
    let key_bits_u32 =
        u32::try_from(key_bits).map_err(|_| TpmCryptoError::InvalidKdfKeyBits(key_bits))?;

    Ok((key_bits.div_ceil(8), key_bits_u32.to_be_bytes()))
}

fn check_output_len(output: &[u8], expected: usize) -> Result<(), TpmCryptoError> {
    if output.len() < expected {
        return Err(TpmCryptoError::BufferTooSmall {
            expected,
            actual: output.len(),
        });
    }

    Ok(())
}
