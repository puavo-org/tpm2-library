// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod capability;
mod object;
mod pcr;
mod profile;
mod session;
mod storage;

pub(crate) use profile::Profile;
pub(crate) use storage::PersistentEmulator;

use self::{
    object::ObjectStore,
    pcr::PcrBank,
    session::{Authorization, SessionStore},
};
use crate::command::clear_sensitive;

use openssl::{hash, rand};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmError, TpmWriter,
    data::{Tpm2bDigest, TpmAlgId, TpmCc, TpmRc, TpmRcBase, TpmRcFmt1, TpmRcIndex, TpmSu},
    frame::{
        TpmCommand, TpmCreateCommand, TpmCreatePrimaryCommand, TpmFlushContextCommand,
        TpmFlushContextResponse, TpmGetRandomCommand, TpmGetRandomResponse, TpmLoadCommand,
        TpmLoadExternalCommand, TpmResponseValue, TpmSelfTestCommand, TpmSelfTestResponse,
        TpmShutdownCommand, TpmShutdownResponse, TpmStartupCommand, TpmStartupResponse,
        tpm_marshal_response,
    },
};
use tpm2_service::{TpmEngine, TpmLocality, TpmOutcome};
use zeroize::Zeroize;

#[derive(Default)]
enum Power {
    #[default]
    Cold,
    Resume,
    Started,
}

pub(crate) struct Emulator {
    profile: Profile,
    power: Power,
    pcrs: PcrBank,
    objects: ObjectStore,
    sessions: SessionStore,
}

impl TpmEngine for Emulator {
    type Error = std::convert::Infallible;

    fn execute(
        &mut self,
        locality: TpmLocality,
        command: &TpmCommand,
        response: &mut [u8],
    ) -> Result<TpmOutcome, Self::Error> {
        Ok(match self.dispatch(locality.into(), command, response) {
            Ok(len) => TpmOutcome::Written(len),
            Err(rc) => TpmOutcome::Rejected(rc),
        })
    }
}

impl Emulator {
    const DIGEST_SIZE: usize = 32;
    const MAX_DIGEST_SIZE: usize = tpm2_protocol::constant::MAX_DIGEST_SIZE;
    const FAILURE: TpmRc = TpmRc::Fmt0(TpmRcBase::Failure);
    const VALUE: TpmRc = Self::indexed(TpmRcBase::Value, TpmRcIndex::Parameter(1));
    const SIZE: TpmRc = Self::indexed(TpmRcBase::Size, TpmRcIndex::Parameter(1));

    fn new(profile: Profile, objects: ObjectStore) -> Self {
        Self {
            profile,
            objects,
            power: Power::Cold,
            pcrs: PcrBank::default(),
            sessions: SessionStore::default(),
        }
    }

    #[cfg(feature = "selftest")]
    pub(crate) fn selftest() -> anyhow::Result<Self> {
        let profile = include_str!("../../examples/serve.json").parse()?;
        Ok(Self::new(profile, ObjectStore::default()))
    }

    const fn indexed(base: TpmRcBase, index: TpmRcIndex) -> TpmRc {
        TpmRc::Fmt1(TpmRcFmt1 {
            base,
            index: Some(index),
        })
    }

    fn hash(alg: TpmAlgId, parameter: u8) -> Result<TpmHash, TpmRc> {
        match alg {
            TpmAlgId::Sha1 => Ok(TpmHash::Sha1),
            TpmAlgId::Sha256 => Ok(TpmHash::Sha256),
            TpmAlgId::Sha384 => Ok(TpmHash::Sha384),
            TpmAlgId::Sha512 => Ok(TpmHash::Sha512),
            _ => Err(Self::indexed(
                TpmRcBase::Hash,
                TpmRcIndex::Parameter(parameter),
            )),
        }
    }

    pub(crate) fn reset(&mut self, startup_clear: bool) -> Result<(), TpmRc> {
        if matches!(self.power, Power::Resume) {
            return Ok(());
        }
        self.power = Power::Cold;
        if startup_clear {
            let request = TpmStartupCommand {
                handles: [],
                startup_type: TpmSu::Clear,
            };
            self.startup(request, 0)?;
        }
        Ok(())
    }

    fn parameter_error(err: TpmError) -> TpmRc {
        match err {
            TpmError::InvalidBoolean { .. } | TpmError::VariantNotAvailable { .. } => Self::VALUE,
            TpmError::TooManyBytes { .. } | TpmError::TooManyItems { .. } => Self::SIZE,
            TpmError::UnexpectedEnd { .. } => {
                Self::indexed(TpmRcBase::Insufficient, TpmRcIndex::Parameter(1))
            }
            _ => TpmRc::Fmt0(TpmRcBase::CommandSize),
        }
    }

    fn dispatch(&mut self, locality: u8, cmd: &TpmCommand, buf: &mut [u8]) -> Result<usize, TpmRc> {
        let cc = cmd.cc().map_err(|_| TpmRc::Fmt0(TpmRcBase::CommandCode))?;
        if !self.profile.commands.contains_key(&cc) {
            return Err(TpmRc::Fmt0(TpmRcBase::CommandCode));
        }
        if !matches!(self.power, Power::Started) && cc != TpmCc::Startup {
            return Err(TpmRc::Fmt0(TpmRcBase::Initialize));
        }
        let auth = Authorization::check(self, cmd, cc)?;
        let cmd = auth.command(cmd, buf)?;
        let mut response = self.run_command(cmd, cc, locality)?;
        buf.zeroize();
        let mut writer = TpmWriter::new(buf);
        let rc = TpmRc::Fmt0(TpmRcBase::Success);
        let result = tpm_marshal_response(&response, rc, &auth.responses, &mut writer);
        match &mut response {
            TpmResponseValue::Unseal(reply) => reply.out_data.as_mut().zeroize(),
            TpmResponseValue::ActivateCredential(reply) => reply.cert_info.as_mut().zeroize(),
            TpmResponseValue::GetRandom(reply) => reply.random_bytes.as_mut().zeroize(),
            TpmResponseValue::ContextSave(reply) => reply.context.context_blob.as_mut().zeroize(),
            _ => {}
        }
        result.map_err(|err| {
            log::error!("cannot marshal TPM response: {err}");
            Self::FAILURE
        })?;
        let len = writer.len();
        auth.finish(&mut self.sessions, cc, &mut buf[..len])?;
        Ok(len)
    }

    fn startup(
        &mut self,
        request: TpmStartupCommand,
        locality: u8,
    ) -> Result<TpmStartupResponse, TpmRc> {
        if matches!(self.power, Power::Started) {
            return Err(TpmRc::Fmt0(TpmRcBase::Initialize));
        }
        if !matches!(locality, 0 | 3) {
            return Err(TpmRc::Warn(TpmRcBase::Locality));
        }
        if request.startup_type == TpmSu::State && !matches!(self.power, Power::Resume) {
            return Err(Self::VALUE);
        }
        self.objects.startup(request.startup_type)?;
        self.pcrs.startup(request.startup_type, locality);
        self.sessions = SessionStore::default();
        self.power = Power::Started;
        Ok(TpmStartupResponse::default())
    }

    fn shutdown(&mut self, request: TpmShutdownCommand) -> TpmShutdownResponse {
        self.power = if request.shutdown_type == TpmSu::State {
            Power::Resume
        } else {
            Power::Cold
        };
        TpmShutdownResponse::default()
    }

    fn run_command(
        &mut self,
        cmd: &TpmCommand,
        cc: TpmCc,
        locality: u8,
    ) -> Result<TpmResponseValue, TpmRc> {
        match cc {
            TpmCc::Startup => self
                .startup(cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::Startup),
            TpmCc::Shutdown => Ok(TpmResponseValue::Shutdown(
                self.shutdown(cmd.unmarshal().map_err(Self::parameter_error)?),
            )),
            TpmCc::SelfTest => {
                cmd.unmarshal::<TpmSelfTestCommand>()
                    .map_err(Self::parameter_error)?;
                Self::self_test()?;
                Ok(TpmResponseValue::SelfTest(TpmSelfTestResponse::default()))
            }
            TpmCc::GetCapability => {
                let request = cmd.unmarshal().map_err(|err| match err {
                    TpmError::UnexpectedEnd { offset: 4, .. } => {
                        Self::indexed(TpmRcBase::Insufficient, TpmRcIndex::Parameter(2))
                    }
                    TpmError::UnexpectedEnd { offset: 8, .. } => {
                        Self::indexed(TpmRcBase::Insufficient, TpmRcIndex::Parameter(3))
                    }
                    _ => Self::parameter_error(err),
                })?;
                self.capability(&request)
                    .map(TpmResponseValue::GetCapability)
            }
            TpmCc::GetRandom => self
                .get_random(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::GetRandom),
            TpmCc::PcrRead => self
                .pcrs
                .read(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PcrRead),
            TpmCc::PcrExtend => self
                .pcrs
                .extend(&cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::PcrExtend),
            TpmCc::PcrEvent => self
                .pcrs
                .event(&cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::PcrEvent),
            TpmCc::PcrReset => self
                .pcrs
                .reset(cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::PcrReset),
            TpmCc::StartAuthSession => self
                .sessions
                .start(
                    &cmd.unmarshal().map_err(Self::parameter_error)?,
                    &self.objects,
                    &self.profile,
                )
                .map(TpmResponseValue::StartAuthSession),
            TpmCc::PolicyPcr => self
                .sessions
                .policy_pcr(&cmd.unmarshal().map_err(Self::parameter_error)?, &self.pcrs)
                .map(TpmResponseValue::PolicyPcr),
            TpmCc::PolicySecret => self
                .sessions
                .policy_secret(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicySecret),
            TpmCc::PolicyAuthorize => self
                .sessions
                .policy_authorize(
                    &cmd.unmarshal().map_err(Self::parameter_error)?,
                    &self.objects,
                    &self.profile,
                )
                .map(TpmResponseValue::PolicyAuthorize),
            TpmCc::PolicyCommandCode => self
                .sessions
                .policy_command_code(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicyCommandCode),
            TpmCc::PolicyAuthValue => self
                .sessions
                .policy_auth_value(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicyAuthValue),
            TpmCc::PolicyRestart => self
                .sessions
                .policy_restart(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicyRestart),
            TpmCc::PolicyOr => self
                .sessions
                .policy_or(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicyOr),
            TpmCc::PolicyPassword => self
                .sessions
                .policy_password(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicyPassword),
            TpmCc::PolicyGetDigest => self
                .sessions
                .get_digest(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicyGetDigest),
            _ => self.object_command(cmd, cc, locality),
        }
    }

    fn object_command(
        &mut self,
        cmd: &TpmCommand,
        cc: TpmCc,
        locality: u8,
    ) -> Result<TpmResponseValue, TpmRc> {
        match cc {
            TpmCc::FlushContext => self
                .flush_context(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::FlushContext),
            TpmCc::ContextSave => self
                .objects
                .save_context(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::ContextSave),
            TpmCc::ContextLoad => {
                let mut request = cmd.unmarshal().map_err(Self::parameter_error)?;
                let result = self.objects.load_context(&request);
                request.context.context_blob.as_mut().zeroize();
                result.map(TpmResponseValue::ContextLoad)
            }
            TpmCc::Create => {
                let mut request = cmd
                    .unmarshal::<TpmCreateCommand>()
                    .map_err(Self::parameter_error)?;
                let result = self
                    .profile
                    .check_public(&request.in_public)
                    .and_then(|()| self.objects.create(&mut request, &self.pcrs, locality));
                clear_sensitive(&mut request.in_sensitive);
                result.map(TpmResponseValue::Create)
            }
            TpmCc::Load => {
                let request = cmd
                    .unmarshal::<TpmLoadCommand>()
                    .map_err(Self::parameter_error)?;
                self.profile.check_public(&request.in_public)?;
                self.objects.load(request).map(TpmResponseValue::Load)
            }
            TpmCc::ActivateCredential => self
                .objects
                .activate_credential(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::ActivateCredential),
            TpmCc::Quote => self
                .objects
                .quote(
                    &cmd.unmarshal().map_err(Self::parameter_error)?,
                    &self.pcrs,
                    self.profile.firmware,
                )
                .map(TpmResponseValue::Quote),
            TpmCc::Unseal => self
                .objects
                .unseal(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::Unseal),
            TpmCc::LoadExternal => {
                let request = cmd
                    .unmarshal::<TpmLoadExternalCommand>()
                    .map_err(Self::parameter_error)?;
                self.profile.check_public(&request.in_public)?;
                self.objects
                    .load_external(request)
                    .map(TpmResponseValue::LoadExternal)
            }
            TpmCc::VerifySignature => self
                .objects
                .verify_signature(
                    &cmd.unmarshal().map_err(Self::parameter_error)?,
                    &self.profile,
                )
                .map(TpmResponseValue::VerifySignature),
            TpmCc::CreatePrimary => {
                let mut request = cmd
                    .unmarshal::<TpmCreatePrimaryCommand>()
                    .map_err(Self::parameter_error)?;
                let result = self
                    .profile
                    .check_public(&request.in_public)
                    .and_then(|()| self.objects.create_primary(&request, &self.pcrs, locality));
                clear_sensitive(&mut request.in_sensitive);
                result.map(TpmResponseValue::CreatePrimary)
            }
            TpmCc::NvReadPublic => self
                .objects
                .nv_read_public(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::NvReadPublic),
            TpmCc::NvRead => self
                .objects
                .nv_read(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::NvRead),
            TpmCc::ReadPublic => self
                .objects
                .read_public(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::ReadPublic),
            TpmCc::EvictControl => self
                .objects
                .evict_control(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::EvictControl),
            _ => Err(TpmRc::Fmt0(TpmRcBase::CommandCode)),
        }
    }

    fn flush_context(
        &mut self,
        request: TpmFlushContextCommand,
    ) -> Result<TpmFlushContextResponse, TpmRc> {
        let handle = request.flush_handle.value();
        if !self.sessions.flush(handle) {
            self.objects.flush(handle)?;
        }
        Ok(TpmFlushContextResponse::default())
    }

    fn get_random(&self, request: TpmGetRandomCommand) -> Result<TpmGetRandomResponse, TpmRc> {
        let len = usize::from(request.bytes_requested.value()).min(self.profile.max_digest);
        let mut random_bytes =
            Tpm2bDigest::try_from(&[0; Self::MAX_DIGEST_SIZE][..len]).map_err(|_| Self::FAILURE)?;
        rand::rand_bytes(random_bytes.as_mut()).map_err(|_| Self::FAILURE)?;
        Ok(TpmGetRandomResponse {
            handles: [],
            random_bytes,
        })
    }

    fn self_test() -> Result<(), TpmRc> {
        const SHA256_ABC: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let digest =
            hash::hash(hash::MessageDigest::sha256(), b"abc").map_err(|_| Self::FAILURE)?;
        if digest.as_ref() != SHA256_ABC {
            return Err(Self::FAILURE);
        }
        rand::rand_bytes(&mut [0; Self::DIGEST_SIZE]).map_err(|_| Self::FAILURE)
    }
}
