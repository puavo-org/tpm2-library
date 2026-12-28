// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Headless, single-credential CTAP2 prototype, not a discoverable device.
//!
//! The caller supplies a trusted local consent and verification path. The TPM
//! protects the private key from extraction, not from a compromised host.

mod key;
mod store;

use self::{key::CredentialKey, store::Store};
use ctap_types::{
    Bytes, Vec as CtapVec,
    ctap2::{
        AttestationStatement, AttestationStatementFormat, AuthenticatorDataFlags as Flags,
        AuthenticatorOptions, Error, NoneAttestationStatement, Operation, Response, get_assertion,
        make_credential,
    },
    webauthn::{
        KnownPublicKeyCredentialParameters, PublicKeyCredentialDescriptor,
        PublicKeyCredentialDescriptorRef, PublicKeyCredentialUserEntity,
    },
};
use openssl::{
    rand::rand_bytes,
    sha::{Sha256, sha256},
};
use serde::Deserialize;
use std::{fmt, path::Path};
use tpm2_device::TpmDevice;

/// The operation and request that the user is being asked to approve.
pub struct Interaction<'a> {
    pub operation: Operation,
    pub rp_id: &'a str,
    pub client_data_hash: &'a [u8; 32],
}

/// Authenticator-side checks, implemented by trusted local code, not the CTAP client.
/// Each true result must reflect a fresh check for the supplied interaction.
pub trait UserInteraction {
    fn confirm_presence(&mut self, request: &Interaction<'_>) -> bool;
    fn verify_user(&mut self, request: &Interaction<'_>) -> bool;
}

pub struct Authenticator<U> {
    device: TpmDevice,
    store: Store,
    user: U,
}

impl<U: UserInteraction> Authenticator<U> {
    const MAX_REQUEST: usize = 1024;

    /// Open a private state directory on a trusted local filesystem.
    ///
    /// On Unix, the directory must already exist, be owned by this user, and
    /// have mode 0700. On Windows, pass a path below a local drive root on a
    /// volume that supports persistent ACLs. The directory is created with an
    /// owner-only DACL if missing; an existing directory must already have one.
    /// Windows paths must not traverse symlinks, junctions, or other reparse
    /// points.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be opened, validated or locked.
    pub fn open(device: TpmDevice, state_directory: &Path, user: U) -> anyhow::Result<Self> {
        Ok(Self {
            device,
            store: Store::open(state_directory)?,
            user,
        })
    }

    /// Process one direct CTAP command (command byte followed by CBOR).
    /// Returns a CTAP status byte followed by CBOR on success.
    #[must_use]
    pub fn call(&mut self, request: &[u8]) -> Vec<u8> {
        let result = self.dispatch(request);
        match result {
            Ok(response) => {
                let mut bytes = CtapVec::<u8, 1024>::new();
                response.serialize(&mut bytes);
                bytes.to_vec()
            }
            Err(status) => vec![status.into()],
        }
    }

    fn dispatch(&mut self, request: &[u8]) -> ctap_types::Result<Response> {
        if request.len() > Self::MAX_REQUEST {
            return Err(Error::RequestTooLarge);
        }
        let (&op, data) = request.split_first().ok_or(Error::InvalidCbor)?;
        match Operation::try_from(op) {
            Ok(Operation::MakeCredential) => self
                .make_credential(Self::decode(data)?)
                .map(Response::MakeCredential),
            Ok(Operation::GetAssertion) => self
                .get_assertion(&Self::decode(data)?)
                .map(Response::GetAssertion),
            _ => Err(Error::InvalidCommand),
        }
    }

    fn decode<'a, T: Deserialize<'a>>(data: &'a [u8]) -> ctap_types::Result<T> {
        let (request, remaining) =
            cbor_smol::de::take_from_bytes(data).map_err(|error| match error {
                cbor_smol::Error::SerdeMissingField => Error::MissingParameter,
                cbor_smol::Error::DeserializeBadBool => Error::CborUnexpectedType,
                _ => Error::InvalidCbor,
            })?;
        if !remaining.is_empty() {
            return Err(Error::InvalidCbor);
        }
        Ok(request)
    }

    fn make_credential(
        &mut self,
        req: make_credential::Request<'_>,
    ) -> ctap_types::Result<make_credential::Response> {
        let rp_id = req.rp.id.as_str();
        let client_data_hash =
            Self::check_request(rp_id, req.client_data_hash, req.options.as_ref())?;
        if !req
            .options
            .as_ref()
            .and_then(|options| options.rk)
            .unwrap_or(false)
        {
            return Err(Error::UnsupportedOption);
        }
        if !req
            .pub_key_cred_params
            .0
            .contains(&KnownPublicKeyCredentialParameters::ES256)
        {
            return Err(Error::UnsupportedAlgorithm);
        }
        if req.user.id.is_empty() {
            return Err(Error::InvalidParameter);
        }
        if req.extensions.is_some()
            || req.enterprise_attestation.is_some()
            || req.pin_auth.is_some()
            || req.pin_protocol.is_some()
        {
            return Err(Error::UnsupportedOption);
        }
        let rp_id_hash = sha256(rp_id.as_bytes());
        let interaction = Interaction {
            operation: Operation::MakeCredential,
            rp_id,
            client_data_hash,
        };
        let flags = self.authorize(&interaction, req.options.as_ref())?;
        if let Some(record) = self.store.read().map_err(Self::backend_error)? {
            if record.rp_id_hash == rp_id_hash
                && req.exclude_list.is_some_and(|list| {
                    list.iter().any(|entry| Self::matches_id(entry, &record.id))
                })
            {
                return Err(Error::CredentialExcluded);
            }
            return Err(Error::KeyStoreFull);
        }

        let mut id = [0; 32];
        rand_bytes(&mut id).map_err(Self::backend_error)?;
        let key = CredentialKey::create(&mut self.device).map_err(Self::backend_error)?;
        let (x, y) = key.coordinates().map_err(Self::backend_error)?;
        let cose = cosey::P256PublicKey {
            x: x.into(),
            y: y.into(),
        };
        let mut buffer = [0; 128];
        let public_key =
            cbor_smol::cbor_serialize(&cose, &mut buffer).map_err(Self::backend_error)?;
        let auth_data = make_credential::AuthenticatorData {
            rp_id_hash: &rp_id_hash,
            flags: flags | Flags::ATTESTED_CREDENTIAL_DATA,
            sign_count: 0,
            attested_credential_data: Some(make_credential::AttestedCredentialData {
                aaguid: &[0; 16],
                credential_id: &id,
                credential_public_key: public_key,
            }),
            extensions: None,
        }
        .serialize()?;
        let mut response = make_credential::ResponseBuilder {
            fmt: AttestationStatementFormat::None,
            auth_data,
        }
        .build();
        response.att_stmt = Some(AttestationStatement::None(NoneAttestationStatement {}));
        let key_der = hex::encode(key.to_der().map_err(Self::backend_error)?);
        self.store
            .write(&store::Record {
                rp_id_hash,
                id,
                user_handle: req.user.id,
                key_der,
            })
            .map_err(Self::backend_error)?;
        Ok(response)
    }

    fn get_assertion(
        &mut self,
        req: &get_assertion::Request<'_>,
    ) -> ctap_types::Result<get_assertion::Response> {
        let client_data_hash =
            Self::check_request(req.rp_id, req.client_data_hash, req.options.as_ref())?;
        if req
            .options
            .as_ref()
            .is_some_and(|options| options.rk.is_some())
        {
            return Err(Error::InvalidOption);
        }
        if req.extensions.is_some()
            || req.pin_auth.is_some()
            || req.pin_protocol.is_some()
            || req.enterprise_attestation.is_some()
        {
            return Err(Error::UnsupportedOption);
        }
        let interaction = Interaction {
            operation: Operation::GetAssertion,
            rp_id: req.rp_id,
            client_data_hash,
        };
        let flags = self.authorize(&interaction, req.options.as_ref())?;
        let rp_id_hash = sha256(req.rp_id.as_bytes());
        let record = self
            .store
            .read()
            .map_err(Self::backend_error)?
            .filter(|record| {
                record.rp_id_hash == rp_id_hash
                    && req.allow_list.as_ref().is_none_or(|list| {
                        list.is_empty()
                            || list.iter().any(|entry| Self::matches_id(entry, &record.id))
                    })
            })
            .ok_or(Error::NoCredentials)?;

        let auth_data = get_assertion::AuthenticatorData {
            rp_id_hash: &rp_id_hash,
            flags,
            sign_count: 0,
            attested_credential_data: None,
            extensions: None,
        }
        .serialize()?;
        let mut hash = Sha256::new();
        hash.update(&auth_data);
        hash.update(client_data_hash);
        let key = hex::decode(record.key_der).map_err(Self::backend_error)?;
        let key = CredentialKey::from_der(&key).map_err(Self::backend_error)?;
        let signature = key
            .sign(&mut self.device, &hash.finish())
            .map_err(Self::backend_error)?;
        let mut response = get_assertion::ResponseBuilder {
            credential: PublicKeyCredentialDescriptor {
                id: (&record.id).into(),
                key_type: ctap_types::String::try_from("public-key").map_err(|_| Error::Other)?,
            },
            auth_data,
            signature: Bytes::try_from(signature.as_slice()).map_err(|_| Error::Other)?,
        }
        .build();
        response.user = Some(PublicKeyCredentialUserEntity {
            id: record.user_handle,
            icon: None,
            name: None,
            display_name: None,
        });
        Ok(response)
    }

    fn check_request<'a>(
        rp_id: &str,
        hash: &'a [u8],
        options: Option<&AuthenticatorOptions>,
    ) -> ctap_types::Result<&'a [u8; 32]> {
        if rp_id.is_empty()
            || rp_id.len() > 253
            || !rp_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        {
            return Err(Error::InvalidParameter);
        }
        if options.is_some_and(|options| options.up == Some(false)) {
            return Err(Error::UnsupportedOption);
        }
        hash.try_into().map_err(|_| Error::InvalidParameter)
    }

    fn authorize(
        &mut self,
        request: &Interaction<'_>,
        options: Option<&AuthenticatorOptions>,
    ) -> ctap_types::Result<Flags> {
        if !self.user.confirm_presence(request) {
            return Err(Error::OperationDenied);
        }
        if options.is_some_and(|options| options.uv == Some(true)) {
            if !self.user.verify_user(request) {
                return Err(Error::UvInvalid);
            }
            return Ok(Flags::USER_PRESENCE | Flags::USER_VERIFIED);
        }
        Ok(Flags::USER_PRESENCE)
    }

    fn matches_id(entry: &PublicKeyCredentialDescriptorRef<'_>, id: &[u8; 32]) -> bool {
        entry.key_type == "public-key" && entry.id.as_ref() == id
    }

    fn backend_error(error: impl fmt::Display) -> Error {
        log::debug!("FIDO2 operation: {error:#}");
        Error::Other
    }
}
