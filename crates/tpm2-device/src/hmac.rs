// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    TpmAuthorization, TpmAuthorizationResponse, TpmDeviceError, TpmHmacSession, TpmSession,
    TpmSessionState,
};
use tpm2_crypto::{TpmCryptoError, TpmHash};
use tpm2_protocol::{
    TpmSized, TpmUnmarshal, TpmWriter,
    constant::{MAX_DIGEST_SIZE, MAX_HANDLES, TPM_MAX_COMMAND_SIZE},
    data::{Tpm2bAuth, Tpm2bDigest, Tpm2bName, TpmAlgId, TpmHt, TpmsAuthCommand},
    frame::TpmFrame,
};
use zeroize::{Zeroize, Zeroizing};

/// Inputs to [`crate::TpmDevice::transmit_authorized_with`] for one HMAC command.
/// Neither the authorization value nor the Names are retained by the session.
pub struct TpmHmacAuth<'a> {
    /// Authorization value of the entity. Empty and all-zero values are rejected.
    pub auth_value: &'a Tpm2bAuth,
    /// Trusted object and NV Names in handle order, including repeated Names.
    /// Omit PCR, hierarchy and session handles: their Names are the handles.
    pub names: &'a [Tpm2bName],
}

impl TpmHmacSession {
    pub(super) fn check_auth_value(auth: &Tpm2bAuth) -> Result<(), TpmDeviceError> {
        let key = auth.as_ref();
        if key.is_empty() || openssl::memcmp::eq(key, &[0; Tpm2bAuth::SIZE][..key.len()]) {
            return Err(TpmCryptoError::MissingKey.into());
        }
        Ok(())
    }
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
    ) -> Result<TpmsAuthCommand, TpmDeviceError> {
        let hash = TpmHash::try_from(self.hash_alg())?;
        let cp_hash = Zeroizing::new(Self::command_hash(names, command, hash)?);
        let nonce = TpmSessionState::generate_nonce(self.hash_alg())?;
        let attributes = self.attributes();
        let mut mac = Zeroizing::new([0; MAX_DIGEST_SIZE]);
        let len = hash.hmac_into(
            key,
            &[
                cp_hash.as_ref(),
                nonce.as_ref(),
                self.nonce_tpm().as_ref(),
                &[attributes.bits()],
            ],
            &mut mac[..],
        )?;
        Ok(TpmsAuthCommand {
            session_handle: self.handle(),
            nonce,
            session_attributes: attributes,
            hmac: Tpm2bAuth::try_from(&mac[..len]).map_err(TpmDeviceError::Marshal)?,
        })
    }

    pub(super) fn finish_hmac(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        key: &[u8],
    ) -> Result<(), TpmDeviceError> {
        response.check_session(self)?;
        let auth = &response.auth;
        let hash = TpmHash::try_from(self.hash_alg())?;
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
        self.0.nonce_tpm = auth.nonce;
        Ok(())
    }
}

impl TpmAuthorization<TpmHmacAuth<'_>> for TpmHmacSession {
    fn prepare(
        &mut self,
        command: &impl TpmFrame,
        input: &TpmHmacAuth<'_>,
    ) -> Result<TpmsAuthCommand, TpmDeviceError> {
        Self::check_auth_value(input.auth_value)?;
        self.prepare_hmac(command, input.auth_value.as_ref(), input.names)
    }

    fn finish(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        input: &TpmHmacAuth<'_>,
    ) -> Result<(), TpmDeviceError> {
        self.finish_hmac(response, input.auth_value.as_ref())
    }
}
