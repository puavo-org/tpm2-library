// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    Service, Session, SessionKind, SessionStore, auth_value::Proof, protection::Protection,
};
use tpm2_protocol::{
    TpmResult, TpmUnmarshal, TpmWriter,
    basic::TpmList,
    data::{
        Tpm2bAuth, TpmCc, TpmRc, TpmRcBase, TpmRcIndex, TpmRh, TpmSt, TpmaSession, TpmsAuthCommand,
        TpmsAuthResponse,
    },
    frame::{TpmCommand, TpmFrame, tpm_marshal_response},
};
use zeroize::Zeroize;

const MAX_AUTHORIZATIONS: usize = 2;

#[derive(Default)]
pub(in crate::service) struct Authorization {
    responses: TpmList<TpmsAuthResponse, MAX_AUTHORIZATIONS>,
    slots: [Option<usize>; MAX_AUTHORIZATIONS],
    protection: Option<(usize, Protection)>,
}

impl Authorization {
    const CONTEXT: TpmRc = TpmRc::Fmt0(TpmRcBase::AuthContext);

    pub(in crate::service) fn check(
        service: &Service,
        cmd: &TpmCommand,
        cc: TpmCc,
    ) -> Result<Self, TpmRc> {
        let required = matches!(
            cc,
            TpmCc::PcrExtend
                | TpmCc::PcrEvent
                | TpmCc::PcrReset
                | TpmCc::CreatePrimary
                | TpmCc::EvictControl
                | TpmCc::NvRead
                | TpmCc::Create
                | TpmCc::Load
                | TpmCc::Unseal
                | TpmCc::Quote
                | TpmCc::Sign
                | TpmCc::PolicySecret
                | TpmCc::ActivateCredential
        );
        let mut result = Self::default();
        if cmd.tag().map_err(|_| TpmRc::Fmt0(TpmRcBase::BadTag))? != TpmSt::Sessions {
            return if required {
                Err(TpmRc::Fmt0(TpmRcBase::AuthMissing))
            } else {
                Ok(result)
            };
        }
        if !required && cc != TpmCc::GetRandom {
            return Err(Self::CONTEXT);
        }
        let size = TpmRc::Fmt0(TpmRcBase::AuthSize);
        let area = cmd.auth_area().map_err(|_| size)?;
        let (first, rest) = TpmsAuthCommand::unmarshal(area).map_err(|_| size)?;
        result.add(service, cmd, cc, &first)?;
        if rest.is_empty() {
            return if cc == TpmCc::ActivateCredential {
                Err(TpmRc::Fmt0(TpmRcBase::AuthMissing))
            } else {
                Ok(result)
            };
        }

        let allows_auxiliary =
            matches!(cc, TpmCc::Unseal | TpmCc::Quote) && result.protection.is_none();
        if cc != TpmCc::ActivateCredential && !allows_auxiliary {
            return Err(Self::CONTEXT);
        }
        let (second, tail) = TpmsAuthCommand::unmarshal(rest).map_err(|_| size)?;
        if !tail.is_empty() {
            return Err(Self::CONTEXT);
        }
        if first.session_handle == second.session_handle
            && first.session_handle.value() != TpmRh::Pw.value()
        {
            return Err(Service::indexed(TpmRcBase::Handle, TpmRcIndex::Session(2)));
        }
        result.add(service, cmd, cc, &second)?;
        Ok(result)
    }

    fn add(
        &mut self,
        service: &Service,
        cmd: &TpmCommand,
        cc: TpmCc,
        auth: &TpmsAuthCommand,
    ) -> Result<(), TpmRc> {
        let position = self.responses.len();
        let number = u8::try_from(position + 1).map_err(|_| Service::FAILURE)?;
        let index = TpmRcIndex::Session(number);
        let handle = auth.session_handle.value();
        let slot = if handle == TpmRh::Pw.value() {
            None
        } else {
            Some(
                service
                    .sessions
                    .slot(handle)
                    .ok_or(Service::indexed(TpmRcBase::Handle, index))?,
            )
        };
        let session = slot.and_then(|i| service.sessions.loaded[i].as_ref());
        let attrs = auth.session_attributes;
        let auxiliary = (number == 2 && cc != TpmCc::ActivateCredential) || cc == TpmCc::GetRandom;
        if auxiliary && !attrs.contains(TpmaSession::ENCRYPT) {
            return Err(Self::CONTEXT);
        }
        let failure = Service::indexed(TpmRcBase::BadAuth, index);
        let authorizes_object = matches!(
            cc,
            TpmCc::Unseal
                | TpmCc::Quote
                | TpmCc::Sign
                | TpmCc::Create
                | TpmCc::Load
                | TpmCc::ActivateCredential
        );
        let proof = if authorizes_object && !auxiliary {
            let handles = cmd.handles().map_err(Service::parameter_error)?;
            let (handles, _) = handles.as_chunks::<4>();
            let handle = handles.get(position).ok_or(Service::SIZE)?;
            let (public, value) = service
                .objects
                .object_auth(u32::from_be_bytes(*handle).into(), number)?;
            value.authorize(public, cc, number, &service.pcrs, session, &auth.hmac)?
        } else {
            match session.map(|s| &s.kind) {
                None if !auxiliary && auth.hmac.is_empty() => Proof::Plain,
                None if !auxiliary => return Err(failure),
                Some(SessionKind::Hmac(_)) => Proof::Mac {
                    auth_value: &[],
                    failure,
                },
                _ => return Err(Self::CONTEXT),
            }
        };
        let mut allowed = TpmaSession::CONTINUE_SESSION;
        if session.is_some_and(|s| s.aes) && matches!(proof, Proof::Mac { .. }) {
            allowed |= match cc {
                TpmCc::Create
                | TpmCc::CreatePrimary
                | TpmCc::Load
                | TpmCc::Quote
                | TpmCc::ActivateCredential => TpmaSession::DECRYPT | TpmaSession::ENCRYPT,
                TpmCc::PcrEvent | TpmCc::Sign => TpmaSession::DECRYPT,
                TpmCc::GetRandom | TpmCc::Unseal | TpmCc::NvRead => TpmaSession::ENCRYPT,
                _ => TpmaSession::empty(),
            };
        }
        if !allowed.contains(attrs) {
            return Err(Service::indexed(TpmRcBase::Attributes, index));
        }
        if auth.nonce.len() > session.map_or(0, |s| s.hash().size()) {
            return Err(Service::indexed(TpmRcBase::Nonce, index));
        }
        let mut response = TpmsAuthResponse::default();
        if let Some(session) = session {
            if let Proof::Mac {
                auth_value,
                failure,
            } = proof
            {
                if self.protection.is_some() {
                    return Err(Self::CONTEXT);
                }
                let protection = Protection::new(session, auth, auth_value);
                protection.verify(cmd, cc, &service.objects, &auth.hmac, failure)?;
                self.protection = Some((position, protection));
                response.hmac =
                    Tpm2bAuth::try_from(&[0; Service::MAX_DIGEST_SIZE][..session.hash().size()])
                        .map_err(|_| Service::FAILURE)?;
            }
            response.nonce = Session::nonce(session.nonce_tpm.len())?;
            response.session_attributes = attrs;
        } else {
            response.session_attributes = TpmaSession::CONTINUE_SESSION;
        }
        *self.slots.get_mut(position).ok_or(Service::FAILURE)? = slot;
        self.responses
            .try_push(response)
            .map_err(|_| Service::FAILURE)
    }

    pub(in crate::service) fn command<'a>(
        &self,
        cmd: &'a TpmCommand,
        buf: &'a mut [u8],
    ) -> Result<&'a TpmCommand, TpmRc> {
        match &self.protection {
            Some((_, protection)) => protection.command(cmd, buf),
            None => Ok(cmd),
        }
    }

    pub(in crate::service) fn marshal_response(
        &self,
        response: &impl TpmFrame,
        buf: &mut [u8],
    ) -> TpmResult<usize> {
        buf.zeroize();
        let mut writer = TpmWriter::new(buf);
        let rc = TpmRc::Fmt0(TpmRcBase::Success);
        tpm_marshal_response(response, rc, &self.responses, &mut writer)?;
        Ok(writer.len())
    }

    pub(in crate::service) fn finish(
        self,
        sessions: &mut SessionStore,
        cc: TpmCc,
        frame: &mut [u8],
    ) -> Result<(), TpmRc> {
        if let Some((index, protection)) = self.protection {
            let response = self.responses.get(index).ok_or(Service::FAILURE)?;
            let end = self.responses[..=index]
                .iter()
                .map(tpm2_protocol::TpmSized::len)
                .sum();
            protection.finish(cc, response, end, frame)?;
        }
        for (slot, auth) in self.slots.into_iter().zip(self.responses.iter()) {
            let Some(slot) = slot else { continue };
            let entry = &mut sessions.loaded[slot];
            if !auth
                .session_attributes
                .contains(TpmaSession::CONTINUE_SESSION)
            {
                *entry = None;
                continue;
            }
            let session = entry.as_mut().ok_or(Service::FAILURE)?;
            if let SessionKind::Policy(policy) = &mut session.kind {
                policy.restart()?;
            }
            session.nonce_tpm = auth.nonce;
        }
        Ok(())
    }
}
