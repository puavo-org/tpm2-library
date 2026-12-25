// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen
//! TPM 2.0 RSA cryptographic operations.

use super::TpmPublicTemplate;
use crate::{TpmCryptoError, TpmExternalKey, TpmHash, TpmPrivateComponent, TpmPublicAreaField};
use openssl::{
    bn::BigNum,
    hash::MessageDigest,
    md::Md,
    pkey::{HasPublic, PKey, Private, Public},
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    rsa::{Padding, Rsa, RsaRef},
};
use tpm2_protocol::{
    basic::{TpmUint16, TpmUint32},
    constant::{MAX_DIGEST_SIZE, MAX_RSA_KEY_BYTES},
    data::{
        Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bPublicKeyRsa, TpmAlgId, TpmsRsaParms, TpmtPublic,
        TpmuPublicId, TpmuPublicParms,
    },
};
use zeroize::Zeroizing;

/// RSA public key parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmRsaExternalKey {
    public_key: Tpm2bPublicKeyRsa,
    exponent: TpmUint32,
    key_bits: TpmUint16,
}

const DEFAULT_EXPONENT: u32 = 65537;

fn normalize_exponent(exponent: u32) -> TpmUint32 {
    if exponent == DEFAULT_EXPONENT {
        TpmUint32::new(0)
    } else {
        TpmUint32::new(exponent)
    }
}

fn effective_exponent(exponent: TpmUint32) -> u32 {
    match exponent.value() {
        0 => DEFAULT_EXPONENT,
        value => value,
    }
}

impl TpmRsaExternalKey {
    /// Creates RSA public key parameters after validating the modulus shape.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidKeyBits`](crate::TpmCryptoError::InvalidKeyBits) when
    /// `key_bits` is zero or not byte-aligned.
    /// Returns [`InvalidRsaModulus`](crate::TpmCryptoError::InvalidRsaModulus)
    /// when the modulus length does not match `key_bits`.
    /// Returns [`InvalidRsaExponent`](crate::TpmCryptoError::InvalidRsaExponent)
    /// when the exponent is not zero, odd, and at least three.
    pub fn try_new(
        public_key: Tpm2bPublicKeyRsa,
        exponent: TpmUint32,
        key_bits: TpmUint16,
    ) -> Result<Self, TpmCryptoError> {
        let key_bits_value = key_bits.value();
        if key_bits_value == 0 || !key_bits_value.is_multiple_of(8) {
            return Err(TpmCryptoError::InvalidKeyBits(key_bits_value));
        }

        let modulus_len = public_key.as_ref().len();
        if modulus_len != usize::from(key_bits_value / 8) {
            return Err(TpmCryptoError::InvalidRsaModulus { len: modulus_len });
        }

        let exponent_value = exponent.value();
        if exponent_value != 0 && (exponent_value < 3 || exponent_value.is_multiple_of(2)) {
            return Err(TpmCryptoError::InvalidRsaExponent(exponent));
        }

        Ok(Self {
            public_key,
            exponent,
            key_bits,
        })
    }

    /// Returns the public key modulus.
    #[must_use]
    pub fn public_key(&self) -> &Tpm2bPublicKeyRsa {
        &self.public_key
    }

    /// Returns the public exponent.
    #[must_use]
    pub fn exponent(&self) -> TpmUint32 {
        self.exponent
    }

    /// Returns the key size in bits.
    #[must_use]
    pub fn key_bits(&self) -> TpmUint16 {
        self.key_bits
    }
}

impl TryFrom<&TpmtPublic> for TpmRsaExternalKey {
    type Error = TpmCryptoError;

    fn try_from(public: &TpmtPublic) -> Result<Self, Self::Error> {
        let invalid = |field| TpmCryptoError::InvalidPublicArea {
            object_type: public.object_type,
            field,
        };
        if public.object_type != TpmAlgId::Rsa {
            return Err(invalid(TpmPublicAreaField::ObjectType));
        }
        let TpmuPublicParms::Rsa(params) = &public.parameters else {
            return Err(invalid(TpmPublicAreaField::Parameters));
        };
        let TpmuPublicId::Rsa(modulus) = &public.unique else {
            return Err(invalid(TpmPublicAreaField::Unique));
        };
        let exponent = normalize_exponent(params.exponent.value());
        Self::try_new(*modulus, exponent, params.key_bits)
    }
}

impl<T: HasPublic> TryFrom<&PKey<T>> for TpmRsaExternalKey {
    type Error = TpmCryptoError;

    fn try_from(pkey: &PKey<T>) -> Result<Self, Self::Error> {
        Self::from_rsa(pkey.rsa()?.as_ref())
    }
}

impl TryFrom<&TpmRsaExternalKey> for PKey<Public> {
    type Error = TpmCryptoError;

    /// Converts the modulus and exponent to an OpenSSL public key.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidRsaModulus`](crate::TpmCryptoError::InvalidRsaModulus)
    /// when the modulus is even or shorter than the key size.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    fn try_from(key: &TpmRsaExternalKey) -> Result<Self, Self::Error> {
        let modulus = key.public_key.as_ref();
        let n = BigNum::from_slice(modulus)?;
        if !n.is_odd() || n.num_bits() != i32::from(key.key_bits.value()) {
            return Err(TpmCryptoError::InvalidRsaModulus { len: modulus.len() });
        }
        let exponent = effective_exponent(key.exponent);
        let rsa = Rsa::from_public_components(n, BigNum::from_u32(exponent)?)?;
        Ok(PKey::from_rsa(rsa)?)
    }
}

impl TpmRsaExternalKey {
    /// Extracts the public parameters and private prime from a decoded RSA key.
    ///
    /// # Errors
    ///
    /// Returns an error if the public parameters are invalid or the private
    /// prime is missing or too large for the TPM.
    pub fn from_private_key(
        rsa: &RsaRef<Private>,
    ) -> Result<(Self, <Self as TpmExternalKey>::Sensitive), TpmCryptoError> {
        let public = Self::from_rsa(rsa)?;
        let prime = rsa.p().ok_or(TpmCryptoError::MissingRsaPrivatePrime)?;
        Ok((public, TpmPrivateComponent::try_from(prime)?))
    }

    fn from_rsa(rsa: &RsaRef<impl HasPublic>) -> Result<Self, TpmCryptoError> {
        let n_bytes = rsa.n().to_vec();
        let modulus_len = n_bytes.len();
        let n = Tpm2bPublicKeyRsa::try_from(n_bytes.as_slice())
            .map_err(|_| TpmCryptoError::InvalidRsaModulus { len: modulus_len })?;

        let e_bn = rsa.e();
        if e_bn.is_negative() || e_bn.num_bits() > 32 {
            return Err(TpmCryptoError::InvalidRsaKey);
        }
        let e_bytes = e_bn.to_vec();
        let mut e_buf = [0u8; 4];
        e_buf[4 - e_bytes.len()..].copy_from_slice(&e_bytes);
        let e = u32::from_be_bytes(e_buf);

        let key_bits = u16::try_from(rsa.size() * 8).map_err(|_| TpmCryptoError::InvalidRsaKey)?;

        Self::try_new(n, normalize_exponent(e), TpmUint16::new(key_bits))
    }
}

impl TpmExternalKey for TpmRsaExternalKey {
    type Sensitive = TpmPrivateComponent<{ MAX_RSA_KEY_BYTES / 2 }>;

    fn from_der(bytes: &[u8]) -> Result<(Self, Self::Sensitive), TpmCryptoError> {
        let key = PKey::private_key_from_der(bytes)?;
        Self::from_private_key(key.rsa()?.as_ref())
    }

    fn to_public(&self, template: &TpmPublicTemplate) -> TpmtPublic {
        TpmtPublic {
            object_type: TpmAlgId::Rsa,
            name_alg: template.name_alg(),
            object_attributes: template.object_attributes(),
            auth_policy: template.auth_policy(),
            parameters: TpmuPublicParms::Rsa(TpmsRsaParms {
                symmetric: template.symmetric(),
                scheme: template.rsa_scheme(),
                key_bits: self.key_bits,
                exponent: self.exponent,
            }),
            unique: TpmuPublicId::Rsa(self.public_key),
        }
    }

    fn to_seed(
        &self,
        name_alg: TpmHash,
    ) -> Result<(Tpm2bDigest, Tpm2bEncryptedSecret), TpmCryptoError> {
        let md = name_alg.fixed_md()?;
        let mut seed_buf = Zeroizing::new([0; MAX_DIGEST_SIZE]);
        let seed = &mut seed_buf[..md.size()];
        rand_bytes(seed)?;
        let encrypted_seed = self.oaep(md, seed, b"DUPLICATE\0")?;
        let seed = Tpm2bDigest::try_from(&*seed).map_err(TpmCryptoError::Unmarshal)?;

        Ok((seed, encrypted_seed))
    }
}

impl TpmRsaExternalKey {
    /// Generates a SHA-256 credential seed and encrypts it with RSA-OAEP.
    ///
    /// Leaves `seed` unchanged on error.
    ///
    /// # Errors
    /// Returns an error if generation, encryption or TPM encoding fails.
    pub fn credential_seed(
        &self,
        seed: &mut [u8; 32],
    ) -> Result<Tpm2bEncryptedSecret, TpmCryptoError> {
        let mut generated = Zeroizing::new([0; 32]);
        rand_bytes(&mut generated[..])?;
        let secret = self.oaep(MessageDigest::sha256(), &generated[..], b"IDENTITY\0")?;
        seed.copy_from_slice(&generated[..]);
        Ok(secret)
    }

    /// Performs RSA-OAEP.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::InvalidMessageDigestNid`] if the digest
    /// is unavailable.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    fn oaep(
        &self,
        md: MessageDigest,
        seed: &[u8],
        label: &[u8],
    ) -> Result<Tpm2bEncryptedSecret, TpmCryptoError> {
        let oaep_md = Md::from_nid(md.type_())
            .ok_or_else(|| TpmCryptoError::InvalidMessageDigestNid(md.type_()))?;

        let pkey = PKey::try_from(self)?;
        let mut ctx = PkeyCtx::new(&pkey)?;
        ctx.encrypt_init()?;
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        ctx.set_rsa_oaep_md(oaep_md)?;
        ctx.set_rsa_mgf1_md(oaep_md)?;
        ctx.set_rsa_oaep_label(label)?;

        let mut encrypted = [0; MAX_RSA_KEY_BYTES];
        let len = ctx.encrypt(seed, Some(&mut encrypted))?;
        Tpm2bEncryptedSecret::try_from(&encrypted[..len]).map_err(TpmCryptoError::Unmarshal)
    }
}
