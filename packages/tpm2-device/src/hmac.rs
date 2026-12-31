// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    PolicyKey, TpmAuthorization, TpmAuthorizationResponse, TpmDevice, TpmDeviceError,
    TpmHmacSession, TpmPolicySession, TpmSession, TpmSessionState,
};
use openssl::symm::{Cipher, encrypt};
use tpm2_crypto::{TpmCryptoError, TpmHash};
use tpm2_protocol::{
    TpmUnmarshal, TpmWriter,
    basic::TpmSensitiveBuffer,
    constant::{MAX_DIGEST_SIZE, MAX_HANDLES, TPM_MAX_COMMAND_SIZE},
    data::{
        Tpm2bAuth, Tpm2bDigest, Tpm2bName, Tpm2bNonce, TpmAlgId, TpmHt, TpmRh, TpmaSession,
        TpmsAuthCommand,
    },
    frame::{TpmFrame, TpmNvDefineSpaceCommand},
};
use zeroize::{Zeroize, Zeroizing};

/// Inputs to [`crate::TpmDevice::transmit_authorized_with`] for one HMAC command.
/// Also used after `PolicyAuthValue` in an unsalted policy session.
/// Neither the authorization value nor the Names are retained by the session.
pub struct TpmHmacAuth<'a> {
    /// Authorization value of the entity. Unsalted sessions reject empty and
    /// all-zero values. Salted sessions always compute a full HMAC.
    pub auth_value: &'a Tpm2bAuth,
    /// Trusted object and NV Names in handle order, including repeated Names.
    /// Omit PCR, hierarchy and session handles: their Names are the handles.
    pub names: &'a [Tpm2bName],
}

impl TpmHmacSession {
    pub(super) fn check_auth_value(auth: &Tpm2bAuth) -> Result<(), TpmDeviceError> {
        let key = auth.as_ref();
        if key.is_empty() || openssl::memcmp::eq(key, &[0; MAX_DIGEST_SIZE][..key.len()]) {
            return Err(TpmCryptoError::MissingKey.into());
        }
        Ok(())
    }

    fn session_value(
        &self,
        auth: &Tpm2bAuth,
    ) -> Result<TpmSensitiveBuffer<{ 2 * MAX_DIGEST_SIZE }>, TpmDeviceError> {
        let mut value = TpmSensitiveBuffer::new();
        let bytes = auth.as_ref();
        let auth_bytes = if self.key.as_ref().is_empty() {
            Self::check_auth_value(auth)?;
            bytes
        } else {
            value
                .try_extend_from_slice(&self.key)
                .map_err(TpmDeviceError::Marshal)?;
            // TPM authorization values omit trailing zero octets.
            let len = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            &bytes[..len]
        };
        value
            .try_extend_from_slice(auth_bytes)
            .map_err(TpmDeviceError::Marshal)?;
        Ok(value)
    }

    pub(super) fn cfb_material(
        value: &[u8],
        newer: &Tpm2bNonce,
        older: &Tpm2bNonce,
    ) -> Result<Zeroizing<[u8; 32]>, TpmDeviceError> {
        let mut material = Zeroizing::new([0; 32]);
        TpmHash::Sha256.kdfa_into(value, b"CFB", newer, older, 256, &mut material[..])?;
        Ok(material)
    }

    /// Defines an owner NV index with its authorization value encrypted using
    /// AES-128-CFB. The caller retains the original plaintext command.
    ///
    /// # Errors
    /// Returns an error for an unsalted session, a non-owner handle, an empty
    /// or all-zero PIN, or failed encryption, transmission or authentication.
    pub fn define_pin(
        &mut self,
        device: &mut TpmDevice,
        command: &TpmNvDefineSpaceCommand,
        owner_auth: &Tpm2bAuth,
    ) -> Result<(), TpmDeviceError> {
        let cc = command.cc();
        if self.key.as_ref().is_empty() || command.handles[0].value() != TpmRh::Owner.value() {
            return Err(TpmDeviceError::InvalidAuthorization(cc));
        }
        Self::check_auth_value(&command.auth)?;
        let value = self.session_value(owner_auth)?;
        let nonce = TpmSessionState::generate_nonce(self.hash_alg())?;
        let material = Self::cfb_material(&value, &nonce, self.nonce_tpm())?;
        let (key, iv) = material.split_at(16);
        let ciphertext = Zeroizing::new(encrypt(
            Cipher::aes_128_cfb128(),
            key,
            Some(iv),
            &command.auth,
        )?);
        let encrypted = TpmNvDefineSpaceCommand {
            auth: Tpm2bAuth::try_from(ciphertext.as_slice()).map_err(TpmDeviceError::Marshal)?,
            public_info: command.public_info.clone(),
            handles: command.handles,
        };
        let attributes = self.attributes() | TpmaSession::DECRYPT;
        let auth = self
            .state
            .prepare_hmac(&encrypted, &value, &[], nonce, attributes)?;
        device.exchange(&encrypted, std::slice::from_ref(&auth), |response| {
            let reply = TpmAuthorizationResponse::new(cc, response, &auth.nonce)?;
            if !reply.parameters.is_empty() {
                return Err(TpmDeviceError::InvalidAuthorization(cc));
            }
            self.state.finish_hmac(&reply, &value, attributes)
        })?;
        Ok(())
    }
}

impl TpmSessionState {
    fn command_hash(
        names: &[Tpm2bName],
        command: &impl TpmFrame,
        hash: TpmHash,
    ) -> Result<Tpm2bDigest, TpmDeviceError> {
        let cc = command.cc();
        let mut handles = [0; MAX_HANDLES * size_of::<u32>()];
        let mut handles = TpmWriter::new(&mut handles);
        command
            .marshal_handles(&mut handles)
            .map_err(TpmDeviceError::Marshal)?;
        let (handles, tail) = handles.as_bytes().as_chunks::<{ size_of::<u32>() }>();
        if !tail.is_empty() || handles.len() != command.handles() {
            return Err(TpmDeviceError::InvalidNames(cc));
        }

        let mut hasher = hash.hasher()?;
        hasher.update(&cc.value().to_be_bytes())?;
        let mut names = names.iter();
        for handle in handles {
            let name = match TpmHt::try_from(handle[0]) {
                Ok(TpmHt::Pcr | TpmHt::Permanent | TpmHt::HmacSession | TpmHt::PolicySession) => {
                    handle.as_slice()
                }
                Ok(TpmHt::Transient | TpmHt::Persistent | TpmHt::NvIndex) => {
                    let name = names
                        .next()
                        .ok_or(TpmDeviceError::InvalidNames(cc))?
                        .as_ref();
                    let (alg, digest) =
                        TpmAlgId::unmarshal(name).map_err(|_| TpmDeviceError::InvalidNames(cc))?;
                    if digest.len() != TpmHash::try_from(alg)?.size() {
                        return Err(TpmDeviceError::InvalidNames(cc));
                    }
                    name
                }
                _ => return Err(TpmDeviceError::InvalidNames(cc)),
            };
            hasher.update(name)?;
        }
        if names.next().is_some() {
            return Err(TpmDeviceError::InvalidNames(cc));
        }
        let mut parameters = Zeroizing::new([0; TPM_MAX_COMMAND_SIZE]);
        let mut writer = TpmWriter::new(&mut *parameters);
        command
            .marshal_parameters(&mut writer)
            .map_err(TpmDeviceError::Marshal)?;
        hasher.update(writer.as_bytes())?;
        Ok(hasher.finish()?)
    }

    pub(super) fn prepare_hmac(
        &self,
        command: &impl TpmFrame,
        key: &[u8],
        names: &[Tpm2bName],
        nonce: Tpm2bNonce,
        attributes: TpmaSession,
    ) -> Result<TpmsAuthCommand, TpmDeviceError> {
        let hash = TpmHash::try_from(self.hash_alg)?;
        let cp_hash = Zeroizing::new(Self::command_hash(names, command, hash)?);
        let mut mac = Zeroizing::new([0; MAX_DIGEST_SIZE]);
        let len = hash.hmac_into(
            key,
            &[
                cp_hash.as_ref(),
                nonce.as_ref(),
                self.nonce_tpm.as_ref(),
                &[attributes.bits()],
            ],
            &mut mac[..],
        )?;
        Ok(TpmsAuthCommand {
            session_handle: self.handle,
            nonce,
            session_attributes: attributes,
            hmac: Tpm2bAuth::try_from(&mac[..len]).map_err(TpmDeviceError::Marshal)?,
        })
    }

    pub(super) fn finish_hmac(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        key: &[u8],
        attributes: TpmaSession,
    ) -> Result<(), TpmDeviceError> {
        response.check_session(self, attributes)?;
        let auth = &response.auth;
        let hash = TpmHash::try_from(self.hash_alg)?;
        let mut rp_hash = hash.digest_tpm2b(&[
            &0_u32.to_be_bytes(),
            &response.cc.value().to_be_bytes(),
            response.parameters,
        ])?;
        let verified = hash.hmac_verify(
            key,
            &[
                rp_hash.as_ref(),
                auth.nonce.as_ref(),
                response.nonce_caller.as_ref(),
                &[auth.session_attributes.bits()],
            ],
            auth.hmac.as_ref(),
        );
        rp_hash.as_mut().zeroize();
        verified?;
        self.nonce_tpm = auth.nonce;
        Ok(())
    }
}

impl TpmAuthorization<TpmHmacAuth<'_>> for TpmHmacSession {
    fn prepare(
        &mut self,
        command: &impl TpmFrame,
        input: &TpmHmacAuth<'_>,
    ) -> Result<TpmsAuthCommand, TpmDeviceError> {
        let value = self.session_value(input.auth_value)?;
        let nonce = TpmSessionState::generate_nonce(self.hash_alg())?;
        self.state
            .prepare_hmac(command, &value, input.names, nonce, self.attributes())
    }

    fn finish(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        input: &TpmHmacAuth<'_>,
    ) -> Result<(), TpmDeviceError> {
        let value = self.session_value(input.auth_value)?;
        self.state.finish_hmac(response, &value, self.attributes())
    }
}

impl TpmAuthorization<TpmHmacAuth<'_>> for TpmPolicySession {
    fn prepare(
        &mut self,
        command: &impl TpmFrame,
        input: &TpmHmacAuth<'_>,
    ) -> Result<TpmsAuthCommand, TpmDeviceError> {
        if !matches!(self.key, PolicyKey::Unsalted) {
            return Err(TpmDeviceError::InvalidAuthorization(command.cc()));
        }
        TpmHmacSession::check_auth_value(input.auth_value)?;
        let nonce = TpmSessionState::generate_nonce(self.hash_alg())?;
        self.state.prepare_hmac(
            command,
            input.auth_value.as_ref(),
            input.names,
            nonce,
            self.attributes(),
        )
    }

    fn finish(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        input: &TpmHmacAuth<'_>,
    ) -> Result<(), TpmDeviceError> {
        if !matches!(self.key, PolicyKey::Unsalted) {
            return Err(TpmDeviceError::InvalidAuthorization(response.cc));
        }
        self.state
            .finish_hmac(response, input.auth_value.as_ref(), self.attributes())
    }
}

impl TpmAuthorization<&[Tpm2bName]> for TpmPolicySession {
    fn prepare(
        &mut self,
        command: &impl TpmFrame,
        names: &&[Tpm2bName],
    ) -> Result<TpmsAuthCommand, TpmDeviceError> {
        let PolicyKey::Salted(key) = &self.key else {
            return Err(TpmDeviceError::InvalidAuthorization(command.cc()));
        };
        let nonce = TpmSessionState::generate_nonce(self.hash_alg())?;
        self.state
            .prepare_hmac(command, key, names, nonce, self.attributes())
    }

    fn finish(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        _: &&[Tpm2bName],
    ) -> Result<(), TpmDeviceError> {
        let PolicyKey::Salted(key) = &self.key else {
            return Err(TpmDeviceError::InvalidAuthorization(response.cc));
        };
        self.state.finish_hmac(response, key, self.attributes())
    }
}
