// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Read and write ASN.1 [TPMKey] files without opening a TPM.
//!
//! [`TpmKeyFile::from_bytes`] accepts PEM or binary input. For a known format,
//! [`TpmKeyFile::from_pem`] reads a `TSS2 PRIVATE KEY` block as written by
//! `tpm2sh seal` and `tpm2sh create`, and [`TpmKeyFile::from_der`] reads one
//! BER or DER value. [`TpmKeyFile::to_pem`] and [`TpmKeyFile::to_der`] preserve
//! the parent handle and policies. The example uses an empty private area to
//! illustrate the encoding, not a sealed object that a TPM can load.
//!
//! ```
//! use tpm2_protocol::data::{
//!     Tpm2bPrivate, Tpm2bPublic, TpmAlgId, TpmRh, TpmsKeyedhashParms, TpmtPublic,
//!     TpmuPublicId, TpmuPublicParms,
//! };
//! use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let public = Tpm2bPublic::from(TpmtPublic {
//!         object_type: TpmAlgId::KeyedHash,
//!         name_alg: TpmAlgId::Sha256,
//!         parameters: TpmuPublicParms::KeyedHash(TpmsKeyedhashParms::default()),
//!         unique: TpmuPublicId::KeyedHash(Default::default()),
//!         ..TpmtPublic::default()
//!     });
//!     let parent = TpmRh::Owner.value().into();
//!     let key = TpmKeyFile::from_parts(
//!         TpmKeyType::SealedData,
//!         parent,
//!         &public,
//!         &Tpm2bPrivate::default(),
//!         None,
//!     )?;
//!
//!     let pem = key.to_pem()?;
//!     let key = TpmKeyFile::from_pem(pem.as_bytes())?;
//!     assert_eq!(key.kind(), TpmKeyType::SealedData);
//!     assert_eq!(key.parent(), parent);
//!     Ok(())
//! }
//! ```
//!
//! [`TpmKeyFile::from_parts`] checks that the object type suits the
//! [`TpmKeyType`]. An importable key requires an encrypted seed, sealed data
//! may have one, and a loadable key has none.
//! [`TpmKeyFile::public`] and [`TpmKeyFile::private`] borrow the encoded TPM
//! areas, including their two-byte lengths.
//!
//! | [`TpmKeyType`] | Operation on the TPM                                      |
//! | -------------- | --------------------------------------------------------- |
//! | `Loadable`     | Load the private and public areas under the parent.       |
//! | `Importable`   | Import the duplicate with its encrypted seed, then load.  |
//! | `SealedData`   | Import if needed, load the object, then authorize Unseal. |
//!
//! # Policies
//!
//! [`TpmKeyFile::policy`] returns the main policy and
//! [`TpmKeyFile::auth_policy`] the optional alternatives, set with
//! [`TpmKeyFile::with_policy`] and [`TpmKeyFile::with_auth_policy`]. A
//! `tpm2sh` file can use these entries for `TPM2_PolicyOR` branches as well
//! as signed policies. For `TPM2_PolicyOR`, preserve the order of the branches
//! so each still corresponds to the digest at the same position in the list.
//!
//! A [`TpmKeyPolicyCommand`] stores the command code separately from the body.
//! Its `CommandPolicy` body is not a wire frame or necessarily the command's
//! wire parameters. For example, `tpm2sh` stores `TPM2_PolicyPCR` as the PCR
//! selection followed by the raw digest and `TPM2_PolicyOR` as concatenated
//! branch digests. The caller reconstructs the TPM command for replay.
//!
//! Encoding and decoding check the command code and require an empty body for
//! `TPM2_PolicyAuthValue`, `TPM2_PolicyPassword`, `TPM2_PolicyGetDigest` and
//! `TPM2_PolicyPhysicalPresence`. Other supported bodies are opaque to this
//! crate. In particular, [TPMKey] specifies these field sequences:
//!
//! - `TPM2_PolicyAuthorize`: `TPM2B_PUBLIC`, `TPM2B_DIGEST`, `TPMT_SIGNATURE`.
//! - `TPM2_PolicySecret`: `TPM_HANDLE`, `TPM2B_NAME`, `TPM2B_DIGEST`.
//!
//! [TPMKey]: https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.html

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

mod asn1;
mod error;
mod policy;

pub use error::*;
pub use policy::*;

use crate::asn1::{Octets, TpmAuthPolicyAsn1, TpmKeyAsn1, TpmKeyCommandAsn1};
use pem::{EncodeConfig, LineEnding, Pem};
use rasn::{Codec, error::DecodeError, types::ObjectIdentifier};
use std::{borrow::Cow, fmt};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::{Tpm2b, TpmHandle},
    constant::{MAX_PRIVATE_SIZE, MAX_RSA_KEY_BYTES, TPM_MAX_COMMAND_SIZE},
    data::{Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic, Tpm2bPublicWire, TpmAlgId, TpmHt},
};
use zeroize::{Zeroize, Zeroizing};

/// `id-loadablekey` OID `2.23.133.10.1.3`: a key to be loaded with `TPM2_Load`.
pub const OID_LOADABLE_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unchecked(Cow::Borrowed(&[2, 23, 133, 10, 1, 3]));
/// `id-importablekey` OID `2.23.133.10.1.4`: import before loading.
pub const OID_IMPORTABLE_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unchecked(Cow::Borrowed(&[2, 23, 133, 10, 1, 4]));
/// `id-sealedkey` OID `2.23.133.10.1.5`: data to be extracted with `TPM2_Unseal`.
pub const OID_SEALED_DATA: ObjectIdentifier =
    ObjectIdentifier::new_unchecked(Cow::Borrowed(&[2, 23, 133, 10, 1, 5]));

/// Maximum encoded `TPMKey` file size accepted by the command-line tools.
///
/// The slice decoders do not enforce this limit. Bound the input while reading.
pub const MAX_KEY_FILE_SIZE: usize = 64 * 1024;

/// The type of the TPM key as defined by the OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmKeyType {
    /// `id-loadablekey`: Key to be loaded with `TPM2_Load`.
    Loadable,
    /// `id-importablekey`: Import the duplicate, then load the result.
    Importable,
    /// `id-sealedkey`: Data to be extracted with `TPM2_Unseal`.
    SealedData,
}

impl TpmKeyType {
    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Loadable => OID_LOADABLE_KEY,
            Self::Importable => OID_IMPORTABLE_KEY,
            Self::SealedData => OID_SEALED_DATA,
        }
    }

    fn from_oid(oid: ObjectIdentifier) -> Result<Self, TpmKeyError> {
        [Self::Loadable, Self::Importable, Self::SealedData]
            .into_iter()
            .find(|kind| kind.oid() == oid)
            .ok_or(TpmKeyError::InvalidOid(oid))
    }

    fn validate_algorithm(self, alg: TpmAlgId) -> Result<(), TpmKeyError> {
        match alg {
            TpmAlgId::KeyedHash => Ok(()),
            TpmAlgId::Rsa | TpmAlgId::Ecc if self != Self::SealedData => Ok(()),
            _ => Err(TpmKeyError::InvalidKeyAlgorithm(self, alg)),
        }
    }

    /// TPMKEY §3.1.4 permits an optional import seed for sealed data.
    /// A present seed must encode a nonempty `TPM2B_ENCRYPTED_SECRET`.
    fn validate_secret(self, secret: Option<&[u8]>) -> Result<(), TpmKeyError> {
        match (self, secret) {
            (Self::Loadable, Some(_)) => Err(TpmKeyError::UnexpectedSecret),
            (Self::Importable, None) => Err(TpmKeyError::MissingSecret),
            (_, None) => Ok(()),
            (_, Some(bytes)) => match Tpm2b::<MAX_RSA_KEY_BYTES>::cast(bytes) {
                Ok(seed) if !seed.is_empty() => Ok(()),
                _ => Err(TpmKeyError::InvalidSecret),
            },
        }
    }
}

/// A marshaled TPM value. Debug output shows only its length.
#[derive(Clone, PartialEq, Eq)]
struct EncodedField(Zeroizing<Vec<u8>>);

impl fmt::Debug for EncodedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} bytes]", self.0.len())
    }
}

impl EncodedField {
    fn marshal<T: TpmMarshal + TpmSized>(obj: &T) -> Result<Self, TpmKeyError> {
        let mut buf = Zeroizing::new(vec![0; obj.len().min(TPM_MAX_COMMAND_SIZE)]);
        let mut writer = TpmWriter::new(&mut buf);
        obj.marshal(&mut writer).map_err(TpmKeyError::Marshal)?;
        let len = writer.len();
        buf.truncate(len);
        Ok(Self(buf))
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// High-level runtime representation of a TPM key.
///
/// [`Self::to_der`] and [`Self::to_pem`] check the key type against the
/// public area and the `secret` field before encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmKeyFile {
    kind: TpmKeyType,
    empty_auth: bool,
    policy: Vec<TpmKeyPolicyCommand>,
    secret: Option<EncodedField>,
    auth_policy: Option<Vec<TpmKeyAuthPolicy>>,
    description: Option<String>,
    public: EncodedField,
    private: EncodedField,
    public_alg: TpmAlgId,
    parent: TpmHandle,
    rsa_parent: bool,
}

type DecodedTpmKeyAsn1 = TpmKeyAsn1<Octets<Zeroizing<Vec<u8>>>, Octets<Vec<u8>>, String>;

impl TpmKeyFile {
    /// Constructs a key from its TPM areas and optional encrypted import seed.
    ///
    /// # Errors
    ///
    /// Returns [`TpmKeyError::Marshal`] if a field cannot be encoded, or a
    /// validation error if the algorithm or seed does not match `kind`.
    pub fn from_parts(
        kind: TpmKeyType,
        parent: TpmHandle,
        public: &Tpm2bPublic,
        private: &Tpm2bPrivate,
        secret: Option<&Tpm2bEncryptedSecret>,
    ) -> Result<Self, TpmKeyError> {
        let key = Self {
            kind,
            parent,
            public_alg: public.inner.object_type,
            public: EncodedField::marshal(public)?,
            private: EncodedField::marshal(private)?,
            secret: secret.map(EncodedField::marshal).transpose()?,
            empty_auth: false,
            policy: Vec::new(),
            auth_policy: None,
            description: None,
            rsa_parent: false,
        };
        key.validate_fields()?;
        Ok(key)
    }

    fn validate_fields(&self) -> Result<(), TpmKeyError> {
        self.kind.validate_algorithm(self.public_alg)?;
        if self.rsa_parent && TpmHt::from_handle(self.parent.value()) != Some(TpmHt::Permanent) {
            return Err(TpmKeyError::InvalidParent(self.parent.value()));
        }
        self.kind.validate_secret(self.secret())
    }

    /// Records whether the object has an empty authorization value.
    #[must_use]
    pub fn with_empty_auth(mut self, empty_auth: bool) -> Self {
        self.empty_auth = empty_auth;
        self
    }

    /// Replaces the policy commands.
    #[must_use]
    pub fn with_policy(mut self, policy: Vec<TpmKeyPolicyCommand>) -> Self {
        self.policy = policy;
        self
    }

    /// Sets the `authPolicy` entries or removes the field for an empty list.
    #[must_use]
    pub fn with_auth_policy(mut self, auth_policy: Vec<TpmKeyAuthPolicy>) -> Self {
        self.auth_policy = (!auth_policy.is_empty()).then_some(auth_policy);
        self
    }

    /// Sets the description. `None` or an empty string removes the field.
    #[must_use]
    pub fn with_description(mut self, description: Option<String>) -> Self {
        self.description = description.filter(|description| !description.is_empty());
        self
    }

    /// Sets the handle of the parent object or hierarchy.
    #[must_use]
    pub fn with_parent(mut self, parent: TpmHandle) -> Self {
        self.parent = parent;
        self
    }

    /// Selects an RSA primary for a hierarchy parent. Encoding rejects a true
    /// `rsaParent` flag unless the parent is a permanent handle.
    #[must_use]
    pub fn with_rsa_parent(mut self, rsa_parent: bool) -> Self {
        self.rsa_parent = rsa_parent;
        self
    }

    /// Returns the key type represented by the ASN.1 object identifier.
    #[must_use]
    pub fn kind(&self) -> TpmKeyType {
        self.kind
    }

    /// Returns `true` if the file marks the authorization value as empty.
    #[must_use]
    pub fn empty_auth(&self) -> bool {
        self.empty_auth
    }

    /// Borrows the policy commands in file order.
    #[must_use]
    pub fn policy(&self) -> &[TpmKeyPolicyCommand] {
        &self.policy
    }

    /// Borrows the marshaled `TPM2B_ENCRYPTED_SECRET` stored in the `secret`
    /// field.
    #[must_use]
    pub fn secret(&self) -> Option<&[u8]> {
        self.secret.as_ref().map(EncodedField::bytes)
    }

    /// Borrows the optional `authPolicy` entries.
    #[must_use]
    pub fn auth_policy(&self) -> Option<&[TpmKeyAuthPolicy]> {
        self.auth_policy.as_deref()
    }

    /// Removes and returns the `authPolicy` entries without copying them.
    pub fn take_auth_policy(&mut self) -> Option<Vec<TpmKeyAuthPolicy>> {
        self.auth_policy.take()
    }

    /// Borrows the optional key description.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Returns `true` if the file specifies an RSA parent.
    #[must_use]
    pub fn rsa_parent(&self) -> bool {
        self.rsa_parent
    }

    /// Returns the handle of the parent object or hierarchy.
    #[must_use]
    pub fn parent(&self) -> TpmHandle {
        self.parent
    }

    /// Borrows the marshaled `TPM2B_PUBLIC`, including its size prefix.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        self.public.bytes()
    }

    /// Borrows the marshaled `TPM2B_PRIVATE`, including its size prefix.
    #[must_use]
    pub fn private(&self) -> &[u8] {
        self.private.bytes()
    }

    /// Returns the object type from the public area.
    #[must_use]
    pub const fn public_alg(&self) -> TpmAlgId {
        self.public_alg
    }

    /// Encodes the key as a PEM string.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::to_der`].
    pub fn to_pem(&self) -> Result<String, TpmKeyError> {
        let der = self.to_der()?;
        let pem = Pem::new("TSS2 PRIVATE KEY", der);
        let cfg = EncodeConfig::new().set_line_ending(LineEnding::LF);
        let encoded = pem::encode_config(&pem, cfg);
        pem.into_contents().zeroize();
        Ok(encoded)
    }

    /// Decodes a PEM-encoded `TPMKey` file.
    ///
    /// # Errors
    ///
    /// Returns [`Pem`](TpmKeyError::Pem) when PEM parsing fails, or
    /// [`InvalidPemTag`](TpmKeyError::InvalidPemTag) when the tag is not
    /// `TSS2 PRIVATE KEY`. Propagates errors from [`Self::from_der`] for the
    /// decoded payload.
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self, TpmKeyError> {
        let pem = pem::parse(pem_bytes).map_err(TpmKeyError::Pem)?;
        let result = if pem.tag() == "TSS2 PRIVATE KEY" {
            Self::from_der(pem.contents())
        } else {
            Err(TpmKeyError::InvalidPemTag(pem.tag().to_string()))
        };
        pem.into_contents().zeroize();
        result
    }

    /// Tries PEM first, then binary BER or DER if PEM parsing fails.
    /// A parsed PEM block with the wrong tag or an invalid payload is an
    /// error, not a reason to reinterpret the input as binary.
    ///
    /// # Errors
    ///
    /// Returns a decoding or validation error from [`Self::from_pem`] or
    /// [`Self::from_der`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TpmKeyError> {
        match Self::from_pem(bytes) {
            Err(TpmKeyError::Pem(_)) => Self::from_der(bytes),
            result => result,
        }
    }

    /// Encodes the key as DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Asn1Encode`](TpmKeyError::Asn1Encode) if DER encoding fails,
    /// or a validation error for a mismatched algorithm, parent, secret,
    /// command code or policy body.
    pub fn to_der(&self) -> Result<Vec<u8>, TpmKeyError> {
        self.validate_fields()?;

        let branches = self.auth_policy.iter().flatten();
        for command in self
            .policy
            .iter()
            .chain(branches.flat_map(TpmKeyAuthPolicy::policy))
        {
            command.validate()?;
        }

        let asn1 = self.to_asn1();
        rasn::der::encode(&asn1).map_err(TpmKeyError::Asn1Encode)
    }

    /// Decodes exactly one BER or DER `TPMKey` value.
    ///
    /// # Errors
    ///
    /// Returns [`Asn1Decode`](TpmKeyError::Asn1Decode) when decoding fails or
    /// bytes remain after the `TPMKey` value,
    /// [`Unmarshal`](TpmKeyError::Unmarshal) for malformed TPM blobs, or a
    /// validation error for an invalid OID,
    /// algorithm, parent, secret, command code or policy body.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self, TpmKeyError> {
        let (asn1, remainder) = rasn::ber::decode_with_remainder(der_bytes)?;
        if !remainder.is_empty() {
            return Err(DecodeError::unexpected_extra_data(remainder.len(), Codec::Ber).into());
        }
        Self::from_asn1(asn1)
    }

    fn to_asn1(&self) -> TpmKeyAsn1<Octets<&[u8]>, Octets<&[u8]>, &str> {
        let policy = (!self.policy.is_empty())
            .then(|| self.policy.iter().map(TpmKeyCommandAsn1::from).collect());
        let auth_policy = self
            .auth_policy()
            .map(|list| list.iter().map(TpmAuthPolicyAsn1::from).collect());
        TpmKeyAsn1 {
            key_type: self.kind.oid(),
            empty_auth: self.empty_auth.then_some(true),
            policy,
            secret: self.secret().map(Octets),
            auth_policy,
            description: self.description(),
            rsa_parent: self.rsa_parent.then_some(true),
            parent: self.parent.into(),
            pubkey: Octets(self.public()),
            privkey: Octets(self.private()),
        }
    }

    fn from_asn1(asn1: DecodedTpmKeyAsn1) -> Result<Self, TpmKeyError> {
        let public_alg = Tpm2bPublicWire::cast(&asn1.pubkey.0)
            .and_then(Tpm2bPublicWire::inner)
            .map_err(TpmKeyError::Unmarshal)?
            .object_type;
        Tpm2b::<MAX_PRIVATE_SIZE>::validate(&asn1.privkey.0).map_err(TpmKeyError::Unmarshal)?;

        let mut key = Self {
            kind: TpmKeyType::from_oid(asn1.key_type)?,
            public: EncodedField(asn1.pubkey.0),
            private: EncodedField(asn1.privkey.0),
            public_alg,
            parent: TpmHandle::new(asn1.parent),
            empty_auth: asn1.empty_auth.unwrap_or_default(),
            policy: Vec::new(),
            auth_policy: None,
            secret: asn1.secret.map(|Octets(bytes)| EncodedField(bytes)),
            description: asn1.description,
            rsa_parent: asn1.rsa_parent.unwrap_or_default(),
        };
        key.validate_fields()?;

        key.policy = asn1
            .policy
            .unwrap_or_default()
            .into_iter()
            .map(TpmKeyPolicyCommand::try_from)
            .collect::<Result<_, _>>()?;

        key.auth_policy = asn1
            .auth_policy
            .map(|branches| {
                branches
                    .into_iter()
                    .map(TpmKeyAuthPolicy::try_from)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;

        Ok(key)
    }
}

impl TryFrom<TpmAuthPolicyAsn1<Octets<Vec<u8>>, String>> for TpmKeyAuthPolicy {
    type Error = TpmKeyError;

    fn try_from(val: TpmAuthPolicyAsn1<Octets<Vec<u8>>, String>) -> Result<Self, Self::Error> {
        let cmds = val
            .policy
            .into_iter()
            .map(TpmKeyPolicyCommand::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self::new(val.name, cmds))
    }
}

impl<'a> From<&'a TpmKeyAuthPolicy> for TpmAuthPolicyAsn1<Octets<&'a [u8]>, &'a str> {
    fn from(p: &'a TpmKeyAuthPolicy) -> Self {
        Self {
            name: p.name(),
            policy: p.policy().iter().map(TpmKeyCommandAsn1::from).collect(),
        }
    }
}
