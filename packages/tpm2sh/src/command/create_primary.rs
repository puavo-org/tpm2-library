// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::{Hierarchy, Task},
    command::{
        common::{ObjectAuth, resolve_public_template},
        ek::EndorsementKey,
        load::replay_policy,
        policy::{self, ObjectPolicy, PolicyArg},
    },
    task::{TaskContext, TaskState},
};
use anyhow::{Result, bail, ensure};
use argh::FromArgs;
use tpm2_crypto::TpmPublicTemplate;
use tpm2_device::TpmDevice;
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::{
    data::{
        Tpm2bPublic, TpmAlgId, TpmEccCurve, TpmRh, TpmsEccPoint, TpmuPublicId, TpmuPublicParms,
    },
    frame::{TpmCreatePrimaryCommand, TpmCreatePrimaryResponse},
};
use zeroize::Zeroize;

/// Create a primary key.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "create-primary",
    usage = "[options] <algorithm>",
    help_triggers("-h", "--help", "help")
)]
pub struct CreatePrimary {
    /// owner (default), endorsement, platform or null
    #[argh(option, short = 'H')]
    pub hierarchy: Option<Hierarchy>,

    /// create a TCG endorsement key
    #[argh(switch)]
    ek: bool,

    /// key template, e.g. ecc-nist-p256:sha256
    #[argh(positional)]
    pub algorithm: TpmPublicTemplate,

    /// read the object password from a command instead of stdin
    #[argh(option, arg_name = "command")]
    password_cmd: Option<tpm2_cli::SecretCommand>,

    /// object password encoding: text (default) or hex
    #[argh(option, arg_name = "format")]
    password_format: Option<crate::command::common::PasswordFormat>,

    /// set an empty object password
    #[argh(switch)]
    no_password: bool,

    /// policy mode: only (default), or-password (allow either)
    #[argh(option, arg_name = "mode")]
    policy_mode: Option<crate::command::common::PolicyMode>,

    /// expression or hash:key.pem:expression (repeatable)
    #[argh(option)]
    policy: Vec<PolicyArg>,

    /// enable dictionary attack protection
    #[argh(switch)]
    pub lock: bool,
}

impl Task for CreatePrimary {
    fn validate(&self) -> Result<()> {
        if self.ek {
            ensure!(
                matches!(self.hierarchy, None | Some(Hierarchy::Endorsement))
                    && self.password_cmd.is_none()
                    && self.password_format.is_none()
                    && !self.no_password
                    && self.policy_mode.is_none()
                    && self.policy.is_empty()
                    && !self.lock,
                "--ek requires the endorsement hierarchy and forbids password options, --policy and --lock"
            );
            let supported = match self.algorithm.public_parms() {
                TpmuPublicParms::Rsa(rsa) => rsa.key_bits.value() == 2048,
                TpmuPublicParms::Ecc(ecc) => ecc.curve_id == TpmEccCurve::NistP256,
                _ => false,
            };
            ensure!(
                supported
                    && self.algorithm.is_storage_parent()
                    && self.algorithm.name_alg() == TpmAlgId::Sha256,
                "--ek requires rsa-2048:sha256 or ecc-nist-p256:sha256"
            );
        }
        policy::validate(&self.policy)?;
        self.object_auth()?
            .validate(self.password_cmd.as_ref(), self.password_format, false)
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        self.execute_command(task_state, writer, device)
    }
}

impl CreatePrimary {
    fn object_auth(&self) -> Result<ObjectAuth> {
        if self.ek {
            return Ok(ObjectAuth::Policy);
        }
        ObjectAuth::new(
            self.policy.iter().map(PolicyArg::requires_password),
            self.no_password,
            self.policy_mode,
        )
    }

    pub(crate) fn ek_unique(algorithm: TpmAlgId) -> Result<TpmuPublicId> {
        Ok(match algorithm {
            TpmAlgId::Rsa => TpmuPublicId::Rsa([0; 256].as_slice().try_into()?),
            TpmAlgId::Ecc => TpmuPublicId::Ecc(TpmsEccPoint {
                x: [0; 32].as_slice().try_into()?,
                y: [0; 32].as_slice().try_into()?,
            }),
            _ => bail!("unsupported EK type"),
        })
    }

    pub(super) fn ek_policy() -> Result<ObjectPolicy> {
        let expression = TpmPolicyExpression::Secret {
            auth_handle: TpmRh::Endorsement.value().into(),
            copy_ref: None,
        };
        let context = TpmPolicyContext::default();
        let alg = TpmAlgId::Sha256;
        let compiled = expression.compile(alg, &context)?;
        ObjectPolicy::from_compiled(&compiled, &context, alg)
    }

    fn build_command(
        &self,
        task_state: &TaskState,
        device: &mut TpmDevice,
        object_auth: ObjectAuth,
    ) -> Result<(TpmCreatePrimaryCommand, ObjectPolicy)> {
        let primary_handle = if self.ek {
            TpmRh::Endorsement
        } else {
            self.hierarchy.unwrap_or_default().into()
        };

        let object_attributes =
            object_auth.creation_attributes(self.ek || self.lock, &self.algorithm);

        let policy = if self.ek {
            Self::ek_policy()?
        } else {
            ObjectPolicy::compile(&self.policy, task_state, device, self.algorithm.name_alg())?
        };
        let mut public_area =
            resolve_public_template(&self.algorithm, object_attributes, policy.digest)?;
        if self.ek {
            public_area.unique = Self::ek_unique(public_area.object_type)?;
        }

        let cmd = TpmCreatePrimaryCommand {
            in_public: Tpm2bPublic { inner: public_area },
            handles: [primary_handle.value().into()],
            ..Default::default()
        };

        Ok((cmd, policy))
    }

    fn execute_command(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        device: &mut TpmDevice,
    ) -> Result<()> {
        let object_auth = self.object_auth()?;
        let (mut cmd, policy) = self.build_command(task_state, device, object_auth)?;
        let policy_blob = replay_policy(&policy.common, &policy.paths, cmd.in_public.name_alg)?;
        let auth = task_state.auth_for(cmd.handles[0]);
        cmd.in_sensitive.inner.user_auth = object_auth.read(
            self.password_cmd.as_ref(),
            self.password_format,
            tpm2_crypto::TpmHash::try_from(cmd.in_public.name_alg)?.size(),
        )?;
        let result = task_state.execute(device, &cmd, Some(&auth));
        cmd.in_sensitive.inner.user_auth.zeroize();
        let resp = result?.unmarshal::<TpmCreatePrimaryResponse>()?;

        let object_handle = resp.handles[0];
        task_state.track(device, object_handle)?;
        if self.ek {
            let mut expected = cmd.in_public.inner;
            (_, expected.unique) =
                EndorsementKey::read_certificate(task_state, device, expected.object_type)?;
            ensure!(
                resp.out_public.inner == expected,
                "generated EK does not match the template and NV certificate"
            );
            task_state.remember_object_name(object_handle, &resp.out_public.inner, resp.name)?;
        }

        task_state.publish_transient(
            device,
            writer,
            object_handle,
            resp.out_public.inner,
            Tpm2bPublic::default().inner,
            policy_blob,
        )
    }
}
