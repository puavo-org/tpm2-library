// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! TPM 2.0 ECC curves and cryptographic operations.

use super::TpmPublicTemplate;
use crate::{
    KDF_LABEL_DUPLICATE, TpmCryptoError, TpmExternalKey, TpmHash, TpmPrivateComponent,
    TpmPublicAreaField,
};
use openssl::{
    bn::{BigNum, BigNumContext},
    derive::Deriver,
    ec::{EcGroup, EcGroupRef, EcKey, EcKeyRef, EcPointRef, PointConversionForm},
    nid::Nid,
    pkey::{HasPublic, PKey, Private, Public},
};
use strum::{Display, EnumString};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    constant::{MAX_DIGEST_SIZE, MAX_ECC_KEY_BYTES},
    data::{
        Tpm2bDigest, Tpm2bEccParameter, Tpm2bEncryptedSecret, TpmAlgId, TpmEccCurve, TpmsEccParms,
        TpmsEccPoint, TpmtKdfScheme, TpmtPublic, TpmuPublicId, TpmuPublicParms,
    },
};
use zeroize::Zeroizing;

const UNCOMPRESSED_POINT_TAG: u8 = 0x04;

/// TPM 2.0 ECC curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString, Display)]
#[strum(serialize_all = "kebab-case")]
#[non_exhaustive]
pub enum TpmEllipticCurve {
    /// NIST P-192 (`TPM_ECC_NIST_P192`).
    NistP192,
    /// NIST P-224 (`TPM_ECC_NIST_P224`).
    NistP224,
    /// NIST P-256 (`TPM_ECC_NIST_P256`).
    NistP256,
    /// NIST P-384 (`TPM_ECC_NIST_P384`).
    NistP384,
    /// NIST P-521 (`TPM_ECC_NIST_P521`).
    NistP521,
    /// The 256-bit Barreto-Naehrig curve (`TPM_ECC_BN_P256`).
    BnP256,
    /// The 638-bit Barreto-Naehrig curve (`TPM_ECC_BN_P638`).
    BnP638,
    /// The SM2 curve (`TPM_ECC_SM2_P256`).
    Sm2P256,
    /// Brainpool P256r1 (`TPM_ECC_BP_P256_R1`).
    #[strum(serialize = "bp-p256-r1")]
    BpP256R1,
    /// Brainpool P384r1 (`TPM_ECC_BP_P384_R1`).
    #[strum(serialize = "bp-p384-r1")]
    BpP384R1,
    /// Brainpool P512r1 (`TPM_ECC_BP_P512_R1`).
    #[strum(serialize = "bp-p512-r1")]
    BpP512R1,
    /// Curve25519 (`TPM_ECC_CURVE_25519`).
    Curve25519,
    /// Curve448 (`TPM_ECC_CURVE_448`).
    Curve448,
}

impl TryFrom<TpmEccCurve> for TpmEllipticCurve {
    type Error = TpmCryptoError;

    fn try_from(curve: TpmEccCurve) -> Result<Self, Self::Error> {
        match curve {
            TpmEccCurve::NistP192 => Ok(Self::NistP192),
            TpmEccCurve::NistP224 => Ok(Self::NistP224),
            TpmEccCurve::NistP256 => Ok(Self::NistP256),
            TpmEccCurve::NistP384 => Ok(Self::NistP384),
            TpmEccCurve::NistP521 => Ok(Self::NistP521),
            TpmEccCurve::BnP256 => Ok(Self::BnP256),
            TpmEccCurve::BnP638 => Ok(Self::BnP638),
            TpmEccCurve::Sm2P256 => Ok(Self::Sm2P256),
            TpmEccCurve::BpP256R1 => Ok(Self::BpP256R1),
            TpmEccCurve::BpP384R1 => Ok(Self::BpP384R1),
            TpmEccCurve::BpP512R1 => Ok(Self::BpP512R1),
            TpmEccCurve::Curve25519 => Ok(Self::Curve25519),
            TpmEccCurve::Curve448 => Ok(Self::Curve448),
            curve => Err(TpmCryptoError::InvalidEccCurve(curve)),
        }
    }
}

impl From<TpmEllipticCurve> for TpmEccCurve {
    fn from(curve: TpmEllipticCurve) -> Self {
        match curve {
            TpmEllipticCurve::NistP192 => Self::NistP192,
            TpmEllipticCurve::NistP224 => Self::NistP224,
            TpmEllipticCurve::NistP256 => Self::NistP256,
            TpmEllipticCurve::NistP384 => Self::NistP384,
            TpmEllipticCurve::NistP521 => Self::NistP521,
            TpmEllipticCurve::BnP256 => Self::BnP256,
            TpmEllipticCurve::BnP638 => Self::BnP638,
            TpmEllipticCurve::Sm2P256 => Self::Sm2P256,
            TpmEllipticCurve::BpP256R1 => Self::BpP256R1,
            TpmEllipticCurve::BpP384R1 => Self::BpP384R1,
            TpmEllipticCurve::BpP512R1 => Self::BpP512R1,
            TpmEllipticCurve::Curve25519 => Self::Curve25519,
            TpmEllipticCurve::Curve448 => Self::Curve448,
        }
    }
}

impl TpmEllipticCurve {
    const NIDS: &[(Self, Nid)] = &[
        (Self::NistP224, Nid::SECP224R1),
        (Self::NistP256, Nid::X9_62_PRIME256V1),
        (Self::NistP384, Nid::SECP384R1),
        (Self::NistP521, Nid::SECP521R1),
        #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
        (Self::NistP192, Nid::X9_62_PRIME192V1),
        #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
        (Self::BpP256R1, Nid::BRAINPOOL_P256R1),
        #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
        (Self::BpP384R1, Nid::BRAINPOOL_P384R1),
        #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
        (Self::BpP512R1, Nid::BRAINPOOL_P512R1),
        #[cfg(not(any(feature = "aws-lc", feature = "aws-lc-fips")))]
        (Self::Sm2P256, Nid::SM2),
    ];
}

impl TryFrom<TpmEllipticCurve> for Nid {
    type Error = TpmCryptoError;

    /// Maps a TPM ECC curve ID to an OpenSSL NID.
    fn try_from(curve: TpmEllipticCurve) -> Result<Self, Self::Error> {
        TpmEllipticCurve::NIDS
            .iter()
            .find_map(|&(id, nid)| (id == curve).then_some(nid))
            .ok_or_else(|| TpmCryptoError::InvalidEccCurve(curve.into()))
    }
}

impl TryFrom<Nid> for TpmEllipticCurve {
    type Error = TpmCryptoError;

    fn try_from(nid: Nid) -> Result<Self, Self::Error> {
        Self::NIDS
            .iter()
            .find_map(|&(curve, id)| (id == nid).then_some(curve))
            .ok_or(TpmCryptoError::InvalidEccNid(nid))
    }
}

/// ECC public key parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmEccExternalKey {
    curve: TpmEllipticCurve,
    unique: TpmsEccPoint,
}

impl TpmEccExternalKey {
    /// Creates ECC public key parameters after validating the curve and point shape.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidEccCurve`](crate::TpmCryptoError::InvalidEccCurve)
    /// when the curve is not supported by this crate's OpenSSL backend.
    /// Returns [`InvalidEccPoint`](crate::TpmCryptoError::InvalidEccPoint)
    /// when the affine point coordinate sizes do not match the curve.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    pub fn try_new(curve: TpmEllipticCurve, unique: TpmsEccPoint) -> Result<Self, TpmCryptoError> {
        let curve_id = curve.into();
        let nid = Nid::try_from(curve)?;
        let group = EcGroup::from_curve_name(nid).map_err(TpmCryptoError::Openssl)?;
        let coord_len = ecc_coord_len(&group)?;

        if unique.x.as_ref().len() != coord_len || unique.y.as_ref().len() != coord_len {
            return Err(TpmCryptoError::InvalidEccPoint {
                curve: curve_id,
                x_len: unique.x.as_ref().len(),
                y_len: unique.y.as_ref().len(),
                expected_len: coord_len,
            });
        }

        Ok(Self { curve, unique })
    }

    /// Returns the curve of the ECC key.
    #[must_use]
    pub fn curve(&self) -> TpmEllipticCurve {
        self.curve
    }
    /// Returns the unique point of the ECC key.
    #[must_use]
    pub fn unique(&self) -> &TpmsEccPoint {
        &self.unique
    }
}

impl TryFrom<&TpmtPublic> for TpmEccExternalKey {
    type Error = TpmCryptoError;

    fn try_from(public: &TpmtPublic) -> Result<Self, Self::Error> {
        let invalid = |field| TpmCryptoError::InvalidPublicArea {
            object_type: public.object_type,
            field,
        };
        if public.object_type != TpmAlgId::Ecc {
            return Err(invalid(TpmPublicAreaField::ObjectType));
        }
        let TpmuPublicParms::Ecc(params) = &public.parameters else {
            return Err(invalid(TpmPublicAreaField::Parameters));
        };
        let TpmuPublicId::Ecc(point) = &public.unique else {
            return Err(invalid(TpmPublicAreaField::Unique));
        };
        Self::try_new(params.curve_id.try_into()?, *point)
    }
}

impl<T: HasPublic> TryFrom<&PKey<T>> for TpmEccExternalKey {
    type Error = TpmCryptoError;

    fn try_from(pkey: &PKey<T>) -> Result<Self, Self::Error> {
        Self::from_ec_key(pkey.ec_key()?.as_ref())
    }
}

impl TryFrom<&TpmEccExternalKey> for PKey<Public> {
    type Error = TpmCryptoError;

    /// Converts the curve and point to an OpenSSL public key.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidEccCurve`](crate::TpmCryptoError::InvalidEccCurve)
    /// if the curve has no OpenSSL mapping, or
    /// [`Openssl`](crate::TpmCryptoError::Openssl) if key validation fails.
    fn try_from(key: &TpmEccExternalKey) -> Result<Self, Self::Error> {
        let group = EcGroup::from_curve_name(Nid::try_from(key.curve)?)?;
        Ok(PKey::from_ec_key(key.to_ec_key(&group)?)?)
    }
}

impl TpmEccExternalKey {
    /// Extracts the public point and private scalar from a decoded EC key.
    ///
    /// # Errors
    ///
    /// Returns an error if the curve or point is unsupported or the private
    /// scalar is too large for the TPM.
    pub fn from_private_key(
        ec_key: &EcKeyRef<Private>,
    ) -> Result<(Self, <Self as TpmExternalKey>::Sensitive), TpmCryptoError> {
        let public = Self::from_ec_key(ec_key)?;
        Ok((public, TpmPrivateComponent::try_from(ec_key.private_key())?))
    }

    fn to_ec_key(&self, group: &EcGroupRef) -> Result<EcKey<Public>, TpmCryptoError> {
        let x = BigNum::from_slice(self.unique.x.as_ref())?;
        let y = BigNum::from_slice(self.unique.y.as_ref())?;
        let key = EcKey::from_public_key_affine_coordinates(group, &x, &y)?;
        key.check_key()?;
        Ok(key)
    }

    fn from_ec_key(ec_key: &EcKeyRef<impl HasPublic>) -> Result<Self, TpmCryptoError> {
        let group = ec_key.group();
        let nid = group
            .curve_name()
            .ok_or(TpmCryptoError::InvalidEccNid(Nid::UNDEF))?;
        let curve = TpmEllipticCurve::try_from(nid)?;

        let mut ctx = BigNumContext::new().map_err(TpmCryptoError::Openssl)?;
        let unique = tpm_make_point(ec_key.public_key(), group, &mut ctx, curve)?;

        Self::try_new(curve, unique)
    }
}

impl TpmExternalKey for TpmEccExternalKey {
    type Sensitive = TpmPrivateComponent<MAX_ECC_KEY_BYTES>;

    fn from_der(bytes: &[u8]) -> Result<(Self, Self::Sensitive), TpmCryptoError> {
        let key = PKey::private_key_from_der(bytes)?;
        Self::from_private_key(key.ec_key()?.as_ref())
    }

    fn to_public(&self, template: &TpmPublicTemplate) -> TpmtPublic {
        TpmtPublic {
            object_type: TpmAlgId::Ecc,
            name_alg: template.name_alg(),
            object_attributes: template.object_attributes(),
            auth_policy: template.auth_policy(),
            parameters: TpmuPublicParms::Ecc(TpmsEccParms {
                symmetric: template.symmetric(),
                scheme: template.ecc_scheme(),
                curve_id: self.curve.into(),
                kdf: TpmtKdfScheme::default(),
            }),
            unique: TpmuPublicId::Ecc(self.unique),
        }
    }

    fn to_seed(
        &self,
        name_alg: TpmHash,
    ) -> Result<(Tpm2bDigest, Tpm2bEncryptedSecret), TpmCryptoError> {
        let mut seed_buf = Zeroizing::new([0; MAX_DIGEST_SIZE]);
        let seed = &mut seed_buf[..name_alg.size()];
        let secret = self.ecdh(name_alg, seed, KDF_LABEL_DUPLICATE)?;
        let seed = Tpm2bDigest::try_from(&*seed).map_err(TpmCryptoError::Unmarshal)?;
        Ok((seed, secret))
    }
}

impl TpmEccExternalKey {
    /// Derives a SHA-256 credential seed and returns the ephemeral public point.
    ///
    /// Leaves `seed` unchanged on error.
    ///
    /// # Errors
    /// Returns an error if key agreement, derivation or TPM encoding fails.
    pub fn credential_seed(
        &self,
        seed: &mut [u8; 32],
    ) -> Result<Tpm2bEncryptedSecret, TpmCryptoError> {
        // The seed fits in one SHA-256 block, which KDFe only copies on success.
        self.ecdh(TpmHash::Sha256, seed, b"IDENTITY")
    }

    /// Derives a SHA-256 session salt and returns the ephemeral public point
    /// for `TPM2_StartAuthSession`.
    ///
    /// # Errors
    /// Returns an error if key agreement, derivation or TPM encoding fails.
    pub fn session_salt(
        &self,
        salt: &mut [u8; 32],
    ) -> Result<Tpm2bEncryptedSecret, TpmCryptoError> {
        self.ecdh(TpmHash::Sha256, salt, b"SECRET")
    }

    fn encrypted_secret(ephemeral: &TpmsEccPoint) -> Result<Tpm2bEncryptedSecret, TpmCryptoError> {
        let mut point_bytes = [0; TpmsEccPoint::SIZE];
        let mut writer = TpmWriter::new(&mut point_bytes);
        ephemeral
            .marshal(&mut writer)
            .map_err(TpmCryptoError::Marshal)?;
        Tpm2bEncryptedSecret::try_from(writer.as_bytes()).map_err(TpmCryptoError::Unmarshal)
    }

    /// Performs ECDH and derives a seed using `KDFe` key derivation function
    /// from TCG TPM 2.0 Architecture specification.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidEccCurve`](crate::TpmCryptoError::InvalidEccCurve)
    /// when the curve is not supported.
    /// Returns [`InvalidHash`](crate::TpmCryptoError::InvalidHash)
    /// when the hash algorithm is not recognized.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    fn ecdh(
        &self,
        name_alg: TpmHash,
        seed: &mut [u8],
        label: &[u8],
    ) -> Result<Tpm2bEncryptedSecret, TpmCryptoError> {
        let group = EcGroup::from_curve_name(Nid::try_from(self.curve)?)?;
        let parent_public_key = PKey::from_ec_key(self.to_ec_key(&group)?)?;
        let mut ctx = BigNumContext::new()?;

        let ephemeral_key = EcKey::generate(&group).map_err(TpmCryptoError::Openssl)?;
        let ephemeral = tpm_make_point(ephemeral_key.public_key(), &group, &mut ctx, self.curve)?;

        let ephemeral_public_key =
            PKey::from_ec_key(ephemeral_key).map_err(TpmCryptoError::Openssl)?;
        let mut deriver = Deriver::new(&ephemeral_public_key).map_err(TpmCryptoError::Openssl)?;
        deriver
            .set_peer(&parent_public_key)
            .map_err(TpmCryptoError::Openssl)?;
        let mut z = Zeroizing::new([0; MAX_ECC_KEY_BYTES]);
        let len = deriver.derive(&mut *z).map_err(TpmCryptoError::Openssl)?;
        let secret = Self::encrypted_secret(&ephemeral)?;
        name_alg.kdfe_into(
            &z[..len],
            label,
            ephemeral.x.as_ref(),
            self.unique.x.as_ref(),
            seed.len() * 8,
            seed,
        )?;
        Ok(secret)
    }
}

fn tpm_make_point(
    point: &EcPointRef,
    group: &EcGroupRef,
    ctx: &mut BigNumContext,
    curve: TpmEllipticCurve,
) -> Result<TpmsEccPoint, TpmCryptoError> {
    let pub_bytes = point
        .to_bytes(group, PointConversionForm::UNCOMPRESSED, ctx)
        .map_err(TpmCryptoError::Openssl)?;

    let expected_len = ecc_coord_len(group)?;
    let point_len = pub_bytes.len().saturating_sub(1);
    let x_len = point_len / 2;
    let y_len = point_len - x_len;

    if pub_bytes.first() != Some(&UNCOMPRESSED_POINT_TAG)
        || x_len != expected_len
        || y_len != expected_len
    {
        return Err(TpmCryptoError::InvalidEccPoint {
            curve: curve.into(),
            x_len,
            y_len,
            expected_len,
        });
    }

    let x = Tpm2bEccParameter::try_from(&pub_bytes[1..=expected_len])
        .map_err(TpmCryptoError::Unmarshal)?;
    let y = Tpm2bEccParameter::try_from(&pub_bytes[1 + expected_len..=2 * expected_len])
        .map_err(TpmCryptoError::Unmarshal)?;

    Ok(TpmsEccPoint { x, y })
}

fn ecc_coord_len(group: &EcGroupRef) -> Result<usize, TpmCryptoError> {
    let degree = group.degree();
    usize::try_from(degree.div_ceil(8)).map_err(|_| TpmCryptoError::InvalidEccGroupDegree(degree))
}
