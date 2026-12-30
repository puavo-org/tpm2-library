// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    TpmAuthorizationResponse, TpmDevice, TpmDeviceError, TpmHmacSession, TpmSession,
    TpmSessionState,
};
use openssl::symm::{Cipher, decrypt};
use tpm2_protocol::{
    basic::Tpm2b,
    constant::MAX_DIGEST_SIZE,
    data::{Tpm2bAuth, TpmCc, TpmRh, TpmSe, TpmaSession},
    frame::TpmGetRandomCommand,
};
use zeroize::{Zeroize, Zeroizing};

impl TpmHmacSession {
    fn read_random(
        &mut self,
        device: &mut TpmDevice,
        command: TpmGetRandomCommand,
    ) -> Result<Zeroizing<Vec<u8>>, TpmDeviceError> {
        let nonce = TpmSessionState::generate_nonce(self.hash_alg())?;
        let auth = self
            .state
            .prepare_hmac(&command, &self.key, &[], nonce, self.attributes())?;
        let response = device.transmit(&command, std::slice::from_ref(&auth))?;
        let reply = TpmAuthorizationResponse::new(TpmCc::GetRandom, response, &auth.nonce)?;
        self.state
            .finish_hmac(&reply, &self.key, self.attributes())?;
        let encrypted =
            Tpm2b::<MAX_DIGEST_SIZE>::cast(reply.parameters).map_err(TpmDeviceError::Unmarshal)?;
        let material = Self::cfb_material(&self.key, &reply.auth.nonce, &auth.nonce)?;
        let (key, iv) = material.split_at(16);
        Ok(Zeroizing::new(decrypt(
            Cipher::aes_128_cfb128(),
            key,
            Some(iv),
            encrypted.data(),
        )?))
    }
}

impl TpmDevice {
    /// Fills `output` with TPM random bytes, repeating short reads as needed.
    ///
    /// Supply the owner, endorsement or platform hierarchy and its nonzero
    /// authorization value to authenticate and encrypt each response with
    /// AES-128-CFB. The bound session is flushed before returning. Without
    /// a binding, the bytes travel in cleartext.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid binding, failed command, invalid
    /// response or failed session cleanup. Clears `output` on error.
    pub fn get_random(
        &mut self,
        output: &mut [u8],
        bind: Option<(TpmRh, &Tpm2bAuth)>,
    ) -> Result<(), TpmDeviceError> {
        let result = match bind {
            Some((hierarchy, auth)) => self.random_bound(output, hierarchy, auth),
            None => self.random_fill(output, None),
        };
        if result.is_err() {
            self.frame.zeroize();
            output.zeroize();
        }
        result
    }

    fn random_bound(
        &mut self,
        output: &mut [u8],
        hierarchy: TpmRh,
        auth: &Tpm2bAuth,
    ) -> Result<(), TpmDeviceError> {
        if !matches!(
            hierarchy,
            TpmRh::Owner | TpmRh::Endorsement | TpmRh::Platform
        ) {
            return Err(TpmDeviceError::InvalidRandomBinding(hierarchy));
        }
        TpmHmacSession::check_auth_value(auth)?;
        let (mut state, key) = TpmHmacSession::builder()
            .with_bind(hierarchy.value().into())
            .with_aes_cfb()
            .start_keyed(self, TpmSe::Hmac, auth)?;
        state.attributes |= TpmaSession::ENCRYPT;
        let mut session = TpmHmacSession { state, key };
        let result = self.random_fill(output, Some(&mut session));
        result.and(session.flush(self))
    }

    fn random_fill(
        &mut self,
        mut output: &mut [u8],
        mut bound: Option<&mut TpmHmacSession>,
    ) -> Result<(), TpmDeviceError> {
        while !output.is_empty() {
            let requested = output.len().min(MAX_DIGEST_SIZE);
            let command = TpmGetRandomCommand {
                handles: [],
                bytes_requested: u16::try_from(requested)
                    .map_err(|_| TpmDeviceError::InvalidFrameSize(requested))?
                    .into(),
            };
            let decrypted;
            let bytes = if let Some(session) = &mut bound {
                decrypted = session.read_random(self, command)?;
                decrypted.as_slice()
            } else {
                let response = self.transmit(&command, Self::NO_SESSIONS)?;
                Tpm2b::<MAX_DIGEST_SIZE>::cast(response.body())
                    .map_err(TpmDeviceError::Unmarshal)?
                    .data()
            };
            let received = bytes.len();
            if received == 0 || received > requested {
                return Err(TpmDeviceError::InvalidRandomSize {
                    requested,
                    received,
                });
            }
            output[..received].copy_from_slice(bytes);
            self.frame.zeroize();
            output = &mut output[received..];
        }
        Ok(())
    }
}
