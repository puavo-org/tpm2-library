// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod auth_value;
mod authorization;
mod protection;

use super::{Emulator, ObjectStore, PcrBank, Profile};
use crate::command::{default_symmetric, policy_or_digest};
pub(super) use auth_value::AuthValue;
pub(super) use authorization::Authorization;
use openssl::rand::rand_bytes;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmMarshal, TpmUnmarshal, TpmWriter,
    data::{
        Tpm2bDigest, Tpm2bNonce, TpmAlgId, TpmCc, TpmHt, TpmRc, TpmRcBase, TpmRcIndex, TpmRh,
        TpmSe, TpmSt, TpmlPcrSelection, TpmtTkAuth,
    },
    frame::{
        TpmPolicyAuthValueCommand, TpmPolicyAuthValueResponse, TpmPolicyAuthorizeCommand,
        TpmPolicyAuthorizeResponse, TpmPolicyCommandCodeCommand, TpmPolicyCommandCodeResponse,
        TpmPolicyGetDigestCommand, TpmPolicyGetDigestResponse, TpmPolicyOrCommand,
        TpmPolicyOrResponse, TpmPolicyPasswordCommand, TpmPolicyPasswordResponse,
        TpmPolicyPcrCommand, TpmPolicyPcrResponse, TpmPolicyRestartCommand,
        TpmPolicyRestartResponse, TpmPolicySecretCommand, TpmPolicySecretResponse,
        TpmStartAuthSessionCommand, TpmStartAuthSessionResponse,
    },
};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum PolicyAuth {
    None,
    Password,
    Hmac,
}

struct PolicySession {
    hash: TpmHash,
    auth: PolicyAuth,
    trial: bool,
    digest: Tpm2bDigest,
    pcr_counter: Option<u32>,
    command: Option<TpmCc>,
}

impl Emulator {
    pub(super) fn endorsement_policy(
        hash: TpmHash,
        previous: &[u8],
        policy_ref: &[u8],
    ) -> Result<Tpm2bDigest, TpmRc> {
        let policy = hash
            .digest_tpm2b(&[
                previous,
                &TpmCc::PolicySecret.value().to_be_bytes(),
                &TpmRh::Endorsement.value().to_be_bytes(),
            ])
            .map_err(|_| Self::FAILURE)?;
        hash.digest_tpm2b(&[&policy, policy_ref])
            .map_err(|_| Self::FAILURE)
    }
}

impl PolicySession {
    fn new(hash: TpmHash, trial: bool) -> Result<Self, TpmRc> {
        let digest = Tpm2bDigest::try_from(&[0; Emulator::MAX_DIGEST_SIZE][..hash.size()])
            .map_err(|_| Emulator::FAILURE)?;
        Ok(Self {
            hash,
            auth: PolicyAuth::None,
            trial,
            digest,
            pcr_counter: None,
            command: None,
        })
    }

    fn restart(&mut self) -> Result<(), TpmRc> {
        *self = Self::new(self.hash, self.trial)?;
        Ok(())
    }

    fn set_auth(&mut self, auth: PolicyAuth) -> Result<(), TpmRc> {
        self.digest = self
            .hash
            .digest_tpm2b(&[&self.digest, &TpmCc::PolicyAuthValue.value().to_be_bytes()])
            .map_err(|_| Emulator::FAILURE)?;
        self.auth = auth;
        Ok(())
    }

    fn check_pcrs(&self, pcrs: &PcrBank) -> Result<(), TpmRc> {
        if self
            .pcr_counter
            .is_some_and(|counter| counter != pcrs.counter())
        {
            return Err(TpmRc::Fmt0(TpmRcBase::PcrChanged));
        }
        Ok(())
    }
}

enum SessionKind {
    Hmac(TpmHash),
    Policy(PolicySession),
}

struct Session {
    kind: SessionKind,
    nonce_tpm: Tpm2bNonce,
    key: Option<Zeroizing<[u8; Emulator::MAX_DIGEST_SIZE]>>,
    aes: bool,
}

impl Session {
    fn derive_key(
        objects: &ObjectStore,
        request: &TpmStartAuthSessionCommand,
        hash: TpmHash,
        nonce: &Tpm2bNonce,
    ) -> Result<Option<Zeroizing<[u8; Emulator::MAX_DIGEST_SIZE]>>, TpmRc> {
        let handle = request.handles[0];
        if handle.value() == TpmRh::Null.value() {
            if !request.encrypted_salt.is_empty() {
                return Err(Emulator::indexed(
                    TpmRcBase::Value,
                    TpmRcIndex::Parameter(2),
                ));
            }
            return Ok(None);
        }
        let mut salt = Zeroizing::new([0; Emulator::MAX_DIGEST_SIZE]);
        let len = objects.salt(handle, &request.encrypted_salt, salt.as_mut())?;
        let mut key = Zeroizing::new([0; Emulator::MAX_DIGEST_SIZE]);
        hash.kdfa_into(
            &salt[..len],
            b"ATH",
            nonce,
            &request.nonce_caller,
            hash.size() * 8,
            key.as_mut(),
        )
        .map_err(|_| Emulator::FAILURE)?;
        Ok(Some(key))
    }

    fn hash(&self) -> TpmHash {
        match &self.kind {
            SessionKind::Hmac(hash) => *hash,
            SessionKind::Policy(policy) => policy.hash,
        }
    }

    fn handle(&self, slot: u32) -> u32 {
        let class = match self.kind {
            SessionKind::Hmac(_) => TpmHt::HmacSession,
            SessionKind::Policy(_) => TpmHt::PolicySession,
        };
        (class as u32) << 24 | slot
    }

    fn nonce(len: usize) -> Result<Tpm2bNonce, TpmRc> {
        let mut bytes = [0; Emulator::MAX_DIGEST_SIZE];
        let nonce = &mut bytes[..len];
        rand_bytes(nonce).map_err(|_| Emulator::FAILURE)?;
        Tpm2bNonce::try_from(&*nonce).map_err(|_| Emulator::FAILURE)
    }
}

#[derive(Default)]
pub(super) struct SessionStore {
    loaded: [Option<Session>; Self::LIMIT as usize],
}

impl SessionStore {
    pub(super) const LIMIT: u32 = 3;
    const HANDLE: TpmRc = Emulator::indexed(TpmRcBase::Handle, TpmRcIndex::Handle(1));

    pub(super) fn count(&self) -> Result<u32, TpmRc> {
        u32::try_from(self.loaded.iter().flatten().count()).map_err(|_| Emulator::FAILURE)
    }

    pub(super) fn handles(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        let selector = (TpmHt::LOADED_SESSION as u32) << 24;
        (0..Self::LIMIT)
            .zip(&self.loaded)
            .filter_map(move |(slot, entry)| {
                entry
                    .as_ref()
                    .map(|session| (selector + slot, session.handle(slot)))
            })
    }

    fn slot(&self, handle: u32) -> Option<usize> {
        let slot = handle & 0x00ff_ffff;
        let index = slot as usize;
        (self.loaded.get(index)?.as_ref()?.handle(slot) == handle).then_some(index)
    }

    pub(super) fn flush(&mut self, handle: u32) -> bool {
        let Some(slot) = self.slot(handle) else {
            return false;
        };
        self.loaded[slot] = None;
        true
    }

    fn session_mut(&mut self, handle: u32) -> Result<&mut PolicySession, TpmRc> {
        let slot = self.slot(handle).ok_or(Self::HANDLE)?;
        match &mut self.loaded[slot].as_mut().ok_or(Self::HANDLE)?.kind {
            SessionKind::Policy(policy) => Ok(policy),
            SessionKind::Hmac(_) => Err(Self::HANDLE),
        }
    }

    pub(super) fn start(
        &mut self,
        request: &TpmStartAuthSessionCommand,
        objects: &ObjectStore,
        profile: &Profile,
    ) -> Result<TpmStartAuthSessionResponse, TpmRc> {
        if request.handles[1].value() != TpmRh::Null.value() {
            return Err(Emulator::indexed(TpmRcBase::Handle, TpmRcIndex::Handle(2)));
        }
        let hash = profile.hash(request.auth_hash, 5)?;
        let nonce_len = request.nonce_caller.len();
        if !(16..=hash.size()).contains(&nonce_len) {
            return Err(Emulator::SIZE);
        }
        let aes = request.symmetric == default_symmetric();
        if !aes && request.symmetric.algorithm != TpmAlgId::Null {
            return Err(Emulator::indexed(
                TpmRcBase::Symmetric,
                TpmRcIndex::Parameter(4),
            ));
        }
        let (slot, entry) = (0..Self::LIMIT)
            .zip(&mut self.loaded)
            .find(|(_, entry)| entry.is_none())
            .ok_or(TpmRc::Warn(TpmRcBase::SessionMemory))?;
        let kind = match request.session_type {
            TpmSe::Hmac => SessionKind::Hmac(hash),
            TpmSe::Policy | TpmSe::Trial => SessionKind::Policy(PolicySession::new(
                hash,
                request.session_type == TpmSe::Trial,
            )?),
            _ => {
                return Err(Emulator::indexed(
                    TpmRcBase::Value,
                    TpmRcIndex::Parameter(3),
                ));
            }
        };
        let nonce_tpm = Session::nonce(nonce_len)?;
        let key = Session::derive_key(objects, request, hash, &nonce_tpm)?;
        let session = Session {
            kind,
            nonce_tpm,
            key,
            aes,
        };
        let handle = session.handle(slot);
        *entry = Some(session);
        Ok(TpmStartAuthSessionResponse {
            handles: [handle.into()],
            nonce_tpm,
        })
    }

    pub(super) fn policy_pcr(
        &mut self,
        request: &TpmPolicyPcrCommand,
        pcrs: &PcrBank,
    ) -> Result<TpmPolicyPcrResponse, TpmRc> {
        let session = self.session_mut(request.handles[0].value())?;
        session.check_pcrs(pcrs)?;
        let current = pcrs.digest(&request.pcrs, 2, session.hash)?;
        let expected = if request.pcr_digest.is_empty() {
            current
        } else {
            if request.pcr_digest.len() != session.hash.size() {
                return Err(Emulator::SIZE);
            }
            if !session.trial && request.pcr_digest != current {
                return Err(Emulator::VALUE);
            }
            request.pcr_digest
        };
        let mut bytes = [0; <TpmlPcrSelection as tpm2_protocol::TpmSized>::SIZE];
        let mut selection = TpmWriter::new(&mut bytes);
        request
            .pcrs
            .marshal(&mut selection)
            .map_err(|_| Emulator::FAILURE)?;
        session.digest = session
            .hash
            .digest_tpm2b(&[
                &session.digest,
                &TpmCc::PolicyPcr.value().to_be_bytes(),
                selection.as_bytes(),
                &expected,
            ])
            .map_err(|_| Emulator::FAILURE)?;
        if !session.trial {
            session.pcr_counter = Some(pcrs.counter());
        }
        Ok(TpmPolicyPcrResponse::default())
    }

    pub(super) fn policy_password(
        &mut self,
        request: TpmPolicyPasswordCommand,
    ) -> Result<TpmPolicyPasswordResponse, TpmRc> {
        self.session_mut(request.handles[0].value())?
            .set_auth(PolicyAuth::Password)?;
        Ok(TpmPolicyPasswordResponse::default())
    }

    pub(super) fn get_digest(
        &mut self,
        request: &TpmPolicyGetDigestCommand,
    ) -> Result<TpmPolicyGetDigestResponse, TpmRc> {
        let session = self.session_mut(request.handles[0].value())?;
        Ok(TpmPolicyGetDigestResponse {
            handles: [],
            policy_digest: session.digest,
        })
    }

    pub(super) fn policy_auth_value(
        &mut self,
        request: TpmPolicyAuthValueCommand,
    ) -> Result<TpmPolicyAuthValueResponse, TpmRc> {
        self.session_mut(request.handles[0].value())?
            .set_auth(PolicyAuth::Hmac)?;
        Ok(TpmPolicyAuthValueResponse::default())
    }

    pub(super) fn policy_command_code(
        &mut self,
        request: TpmPolicyCommandCodeCommand,
    ) -> Result<TpmPolicyCommandCodeResponse, TpmRc> {
        let session = self.session_mut(request.handles[0].value())?;
        if session.command.is_some_and(|code| code != request.code) {
            return Err(Emulator::VALUE);
        }
        session.digest = session
            .hash
            .digest_tpm2b(&[
                &session.digest,
                &TpmCc::PolicyCommandCode.value().to_be_bytes(),
                &request.code.value().to_be_bytes(),
            ])
            .map_err(|_| Emulator::FAILURE)?;
        session.command = Some(request.code);
        Ok(TpmPolicyCommandCodeResponse::default())
    }

    pub(super) fn policy_secret(
        &mut self,
        request: &TpmPolicySecretCommand,
    ) -> Result<TpmPolicySecretResponse, TpmRc> {
        let [hierarchy, handle] = request.handles;
        if hierarchy.value() != TpmRh::Endorsement.value() {
            return Err(Self::HANDLE);
        }
        if !request.cp_hash_a.is_empty() {
            return Err(Emulator::indexed(
                TpmRcBase::Value,
                TpmRcIndex::Parameter(2),
            ));
        }
        if request.expiration.value() != 0 {
            return Err(Emulator::indexed(
                TpmRcBase::Value,
                TpmRcIndex::Parameter(4),
            ));
        }
        let invalid = Emulator::indexed(TpmRcBase::Handle, TpmRcIndex::Handle(2));
        let slot = self.slot(handle.value()).ok_or(invalid)?;
        let session = self.loaded[slot].as_mut().ok_or(invalid)?;
        let SessionKind::Policy(policy) = &mut session.kind else {
            return Err(invalid);
        };
        if !request.nonce_tpm.is_empty() && request.nonce_tpm != session.nonce_tpm {
            return Err(Emulator::indexed(
                TpmRcBase::Nonce,
                TpmRcIndex::Parameter(1),
            ));
        }
        policy.digest =
            Emulator::endorsement_policy(policy.hash, &policy.digest, &request.policy_ref)?;
        Ok(TpmPolicySecretResponse {
            policy_ticket: TpmtTkAuth {
                tag: TpmSt::AuthSecret,
                hierarchy: TpmRh::Null,
                digest: Tpm2bDigest::default(),
            },
            ..Default::default()
        })
    }

    pub(super) fn policy_authorize(
        &mut self,
        request: &TpmPolicyAuthorizeCommand,
        objects: &ObjectStore,
        profile: &Profile,
    ) -> Result<TpmPolicyAuthorizeResponse, TpmRc> {
        let session = self.session_mut(request.handles[0].value())?;
        let (alg, name) = TpmAlgId::unmarshal(&request.key_sign)
            .map_err(|_| Emulator::indexed(TpmRcBase::Value, TpmRcIndex::Parameter(3)))?;
        let signer_hash = profile.hash(alg, 3)?;
        if name.len() != signer_hash.size() {
            return Err(Emulator::indexed(TpmRcBase::Size, TpmRcIndex::Parameter(3)));
        }
        if !session.trial {
            if session.digest != request.approved_policy {
                return Err(Emulator::VALUE);
            }
            let digest = signer_hash
                .digest_tpm2b(&[&request.approved_policy, &request.policy_ref])
                .map_err(|_| Emulator::FAILURE)?;
            objects.check_ticket(&request.check_ticket, &digest, &request.key_sign)?;
        }
        let policy = session
            .hash
            .digest_tpm2b(&[
                &[0; Emulator::MAX_DIGEST_SIZE][..session.hash.size()],
                &TpmCc::PolicyAuthorize.value().to_be_bytes(),
                &request.key_sign,
            ])
            .map_err(|_| Emulator::FAILURE)?;
        session.digest = session
            .hash
            .digest_tpm2b(&[&policy, &request.policy_ref])
            .map_err(|_| Emulator::FAILURE)?;
        Ok(TpmPolicyAuthorizeResponse::default())
    }

    pub(super) fn policy_restart(
        &mut self,
        request: TpmPolicyRestartCommand,
    ) -> Result<TpmPolicyRestartResponse, TpmRc> {
        self.session_mut(request.handles[0].value())?.restart()?;
        Ok(TpmPolicyRestartResponse::default())
    }

    pub(super) fn policy_or(
        &mut self,
        request: &TpmPolicyOrCommand,
    ) -> Result<TpmPolicyOrResponse, TpmRc> {
        let session = self.session_mut(request.handles[0].value())?;
        let list = &request.p_hash_list;
        let size = session.hash.size();
        if list.len() < 2 || list.iter().any(|digest| digest.len() != size) {
            return Err(Emulator::SIZE);
        }
        if !session.trial && !list.contains(&session.digest) {
            return Err(Emulator::VALUE);
        }
        session.digest = policy_or_digest(session.hash, list).map_err(|_| Emulator::FAILURE)?;
        Ok(TpmPolicyOrResponse::default())
    }
}
