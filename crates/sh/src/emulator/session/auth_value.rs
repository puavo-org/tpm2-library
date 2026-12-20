// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, PcrBank, PolicyAuth, Session, SessionKind};
use openssl::memcmp;
use tpm2_protocol::{
    constant::MAX_DIGEST_SIZE,
    data::{Tpm2bAuth, TpmCc, TpmRc, TpmRcBase, TpmRcIndex, TpmaObject},
    frame::TpmReadPublicResponse,
};
use zeroize::Zeroizing;

pub(in crate::emulator) struct AuthValue(Zeroizing<[u8; MAX_DIGEST_SIZE]>);

impl Default for AuthValue {
    fn default() -> Self {
        Self(Zeroizing::new([0; MAX_DIGEST_SIZE]))
    }
}

impl From<&Tpm2bAuth> for AuthValue {
    fn from(value: &Tpm2bAuth) -> Self {
        let mut padded = Self::default();
        padded.0[..value.len()].copy_from_slice(value);
        padded
    }
}

pub(super) enum Proof<'a> {
    Plain,
    Mac {
        auth_value: &'a [u8],
        failure: TpmRc,
    },
}

impl AuthValue {
    pub(super) fn authorize<'a>(
        &'a self,
        public: &TpmReadPublicResponse,
        cc: TpmCc,
        number: u8,
        pcrs: &PcrBank,
        session: Option<&Session>,
        hmac: &Tpm2bAuth,
    ) -> Result<Proof<'a>, TpmRc> {
        let index = TpmRcIndex::Session(number);
        let admin = cc == TpmCc::ActivateCredential && number == 1;
        let attrs = public.out_public.object_attributes;
        let failure = Emulator::indexed(
            if attrs.contains(TpmaObject::NO_DA) {
                TpmRcBase::BadAuth
            } else {
                TpmRcBase::AuthFail
            },
            index,
        );
        let required = if let Some(SessionKind::Policy(policy)) = session.map(|s| &s.kind) {
            if policy.trial {
                return Err(Emulator::indexed(TpmRcBase::Attributes, index));
            }
            policy.check_pcrs(pcrs)?;
            if policy.command.map_or(admin, |code| code != cc) {
                return Err(Emulator::indexed(TpmRcBase::PolicyCc, index));
            }
            if public.out_public.name_alg != policy.hash.into()
                || public.out_public.auth_policy != policy.digest
            {
                return Err(Emulator::indexed(TpmRcBase::PolicyFail, index));
            }
            policy.auth
        } else {
            if (admin && attrs.contains(TpmaObject::ADMIN_WITH_POLICY))
                || (!admin && !attrs.contains(TpmaObject::USER_WITH_AUTH))
            {
                return Err(TpmRc::Fmt0(TpmRcBase::AuthUnavailable));
            }
            if session.is_some() {
                PolicyAuth::Hmac
            } else {
                PolicyAuth::Password
            }
        };
        match required {
            PolicyAuth::None if session.is_some_and(|s| s.key.is_some()) => Ok(Proof::Mac {
                auth_value: &[],
                failure,
            }),
            PolicyAuth::None if !hmac.is_empty() => {
                Err(Emulator::indexed(TpmRcBase::BadAuth, index))
            }
            PolicyAuth::Password if !memcmp::eq(self.0.as_ref(), Self::from(hmac).0.as_ref()) => {
                Err(failure)
            }
            PolicyAuth::None | PolicyAuth::Password => Ok(Proof::Plain),
            PolicyAuth::Hmac => {
                let len = self.0.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                Ok(Proof::Mac {
                    auth_value: &self.0[..len],
                    failure,
                })
            }
        }
    }
}
