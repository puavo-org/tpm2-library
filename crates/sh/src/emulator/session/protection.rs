// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, ObjectStore, Session};
use openssl::{cipher::Cipher, cipher_ctx::CipherCtx, symm::Mode};
use tpm2_crypto::{TpmCryptoError, TpmHash};
use tpm2_protocol::{
    constant::{MAX_DIGEST_SIZE, MAX_HANDLES},
    data::{Tpm2bNonce, TpmCc, TpmHt, TpmRc, TpmaSession, TpmsAuthCommand, TpmsAuthResponse},
    frame::{TpmCommand, TpmResponse},
};
use zeroize::Zeroizing;

pub(super) struct Protection {
    hash: TpmHash,
    value: Zeroizing<[u8; 2 * MAX_DIGEST_SIZE]>,
    len: usize,
    caller: Tpm2bNonce,
    tpm: Tpm2bNonce,
    attributes: TpmaSession,
}

impl Protection {
    pub(super) fn new(session: &Session, auth: &TpmsAuthCommand, auth_value: &[u8]) -> Self {
        let mut value = Zeroizing::new([0; 2 * MAX_DIGEST_SIZE]);
        let key = session
            .key
            .as_ref()
            .map_or(&[][..], |key| &key[..session.hash().size()]);
        let split = key.len();
        let len = split + auth_value.len();
        value[..split].copy_from_slice(key);
        value[split..len].copy_from_slice(auth_value);
        Self {
            hash: session.hash(),
            value,
            len,
            caller: auth.nonce,
            tpm: session.nonce_tpm,
            attributes: auth.session_attributes,
        }
    }

    fn key(&self) -> &[u8] {
        &self.value[..self.len.max(1)]
    }

    pub(super) fn verify(
        &self,
        cmd: &TpmCommand,
        cc: TpmCc,
        objects: &ObjectStore,
        mac: &[u8],
        failure: TpmRc,
    ) -> Result<(), TpmRc> {
        let handles = cmd.handles().map_err(Emulator::parameter_error)?;
        let (handles, tail) = handles.as_chunks::<4>();
        if !tail.is_empty() || handles.len() > MAX_HANDLES {
            return Err(Emulator::SIZE);
        }
        let code = cc.value().to_be_bytes();
        let mut chunks: [&[u8]; MAX_HANDLES + 2] = [&[]; MAX_HANDLES + 2];
        chunks[0] = &code;
        for (name, handle) in chunks[1..].iter_mut().zip(handles) {
            *name = match TpmHt::try_from(handle[0]) {
                Ok(TpmHt::Transient | TpmHt::Persistent) => {
                    objects.name(u32::from_be_bytes(*handle).into())?
                }
                Ok(TpmHt::NvIndex) if cc == TpmCc::NvRead => {
                    objects.nv_name(u32::from_be_bytes(*handle))?
                }
                Ok(TpmHt::Pcr | TpmHt::Permanent | TpmHt::PolicySession) => handle,
                _ => return Err(Emulator::VALUE),
            };
        }
        chunks[handles.len() + 1] = cmd.parameters().map_err(Emulator::parameter_error)?;
        let cp = self
            .hash
            .digest_tpm2b(&chunks[..handles.len() + 2])
            .map_err(|_| Emulator::FAILURE)?;
        self.hash
            .hmac_verify(
                self.key(),
                &[&cp, &self.caller, &self.tpm, &[self.attributes.bits()]],
                mac,
            )
            .map_err(|err| match err {
                TpmCryptoError::MacMismatch => failure,
                _ => Emulator::FAILURE,
            })
    }

    fn crypt(&self, parameters: &mut [u8], mode: Mode, nonce: &Tpm2bNonce) -> Result<(), TpmRc> {
        let (len, rest) = parameters
            .split_first_chunk_mut::<2>()
            .ok_or(Emulator::SIZE)?;
        let data = rest
            .get_mut(..usize::from(u16::from_be_bytes(*len)))
            .ok_or(Emulator::SIZE)?;
        let (newer, older) = match mode {
            Mode::Decrypt => (&self.caller, nonce),
            Mode::Encrypt => (nonce, &self.caller),
        };
        let mut material = Zeroizing::new([0; 32]);
        self.hash
            .kdfa_into(self.key(), b"CFB", newer, older, 256, material.as_mut())
            .map_err(|_| Emulator::FAILURE)?;
        let (key, iv) = material.split_at(16);
        let mut ctx = CipherCtx::new().map_err(|_| Emulator::FAILURE)?;
        let cipher = Some(Cipher::aes_128_cfb128());
        match mode {
            Mode::Decrypt => ctx.decrypt_init(cipher, Some(key), Some(iv)),
            Mode::Encrypt => ctx.encrypt_init(cipher, Some(key), Some(iv)),
        }
        .map_err(|_| Emulator::FAILURE)?;
        let len = ctx
            .cipher_update_inplace(data, data.len())
            .map_err(|_| Emulator::FAILURE)?;
        if len != data.len() || ctx.cipher_final(&mut []).map_err(|_| Emulator::FAILURE)? != 0 {
            return Err(Emulator::FAILURE);
        }
        Ok(())
    }

    pub(super) fn command<'a>(
        &self,
        cmd: &'a TpmCommand,
        buf: &'a mut [u8],
    ) -> Result<&'a TpmCommand, TpmRc> {
        if !self.attributes.contains(TpmaSession::DECRYPT) {
            return Ok(cmd);
        }
        let buf = buf.get_mut(..cmd.len()).ok_or(Emulator::FAILURE)?;
        buf.copy_from_slice(cmd.as_bytes());
        let cmd = TpmCommand::cast_mut(buf).map_err(Emulator::parameter_error)?;
        self.crypt(
            cmd.parameters_mut().map_err(Emulator::parameter_error)?,
            Mode::Decrypt,
            &self.tpm,
        )?;
        Ok(cmd)
    }

    pub(super) fn finish(
        &self,
        cc: TpmCc,
        response: &TpmsAuthResponse,
        auth_end: usize,
        frame: &mut [u8],
    ) -> Result<(), TpmRc> {
        let (parameters, auth) = TpmResponse::cast(frame)
            .and_then(|r| r.parameters_and_auth(cc))
            .map_err(|_| Emulator::FAILURE)?;
        let len = parameters.len();
        let start = frame.len() - auth.len() - len;
        let (parameters, auth) = frame[start..].split_at_mut(len);
        let auth = auth.get_mut(..auth_end).ok_or(Emulator::FAILURE)?;
        if self.attributes.contains(TpmaSession::ENCRYPT) {
            self.crypt(parameters, Mode::Encrypt, &response.nonce)?;
        }
        let rp = self
            .hash
            .digest_tpm2b(&[&0_u32.to_be_bytes(), &cc.value().to_be_bytes(), parameters])
            .map_err(|_| Emulator::FAILURE)?;
        let start = auth
            .len()
            .checked_sub(self.hash.size())
            .ok_or(Emulator::FAILURE)?;
        self.hash
            .hmac_into(
                self.key(),
                &[
                    &rp,
                    &response.nonce,
                    &self.caller,
                    &[self.attributes.bits()],
                ],
                &mut auth[start..],
            )
            .map_err(|_| Emulator::FAILURE)?;
        Ok(())
    }
}
