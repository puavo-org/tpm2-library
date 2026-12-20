// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::{Hierarchy, Task},
    command::{
        common::{Password, parse_creation_attributes, resolve_public_template},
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
        Tpm2bAuth, Tpm2bData, Tpm2bPublic, Tpm2bSensitiveCreate, Tpm2bSensitiveData, TpmAlgId,
        TpmEccCurve, TpmRh, TpmlPcrSelection, TpmsEccPoint, TpmsSensitiveCreate, TpmuPublicId,
        TpmuPublicParms,
    },
    frame::{TpmCreatePrimaryCommand, TpmCreatePrimaryResponse},
};

/// Create a primary key and print its handle.
#[derive(FromArgs, Debug, Clone)]
#[argh(
    subcommand,
    name = "create-primary",
    help_triggers("-h", "--help", "help")
)]
pub struct CreatePrimary {
    /// owner (default), endorsement, platform or null
    #[argh(option, short = 'H')]
    pub hierarchy: Option<Hierarchy>,

    /// create a TCG EK in the endorsement hierarchy
    #[argh(switch)]
    ek: bool,

    /// key algorithm, e.g., ecc-nist-p256:sha256
    #[argh(positional)]
    pub algorithm: TpmPublicTemplate,

    /// authorization value for the new object in hexadecimal
    #[argh(option)]
    pub password: Option<Password>,

    /// policy expression or hash:key.pem:expression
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
                    && self.password.is_none()
                    && self.policy.is_empty()
                    && !self.lock,
                "--ek requires the endorsement hierarchy and forbids --password, --policy and --lock"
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
        policy::validate(&self.policy)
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
    pub(super) fn ek_policy(
        task_state: &TaskState,
        device: &mut TpmDevice,
    ) -> Result<ObjectPolicy> {
        let expression = TpmPolicyExpression::Secret {
            auth_handle: TpmRh::Endorsement.value().into(),
            copy_ref: None,
        };
        let (commands, digest) = expression
            .compile(TpmAlgId::Sha256, &TpmPolicyContext::builder().build()?)?
            .into_parts();
        let (common, paths) = task_state.save_key_policy(device, commands)?;
        Ok(ObjectPolicy {
            digest,
            common,
            paths,
        })
    }

    /// Builds the TPM2_CreatePrimary command.
    ///
    /// # Errors
    ///
    /// Returns an error if argument parsing or policy resolution fails.
    fn build_command(
        &self,
        task_state: &mut TaskState,
        device: &mut TpmDevice,
    ) -> Result<(TpmCreatePrimaryCommand, ObjectPolicy)> {
        let primary_handle = if self.ek {
            TpmRh::Endorsement
        } else {
            self.hierarchy.unwrap_or_default().into()
        };

        let user_auth = Tpm2bAuth::try_from(self.password.as_deref().unwrap_or_default())?;
        let object_attributes = parse_creation_attributes(
            self.password.is_some(),
            self.ek || !self.policy.is_empty(),
            self.ek || self.lock,
            &self.algorithm,
        )?;

        let policy = if self.ek {
            Self::ek_policy(task_state, device)?
        } else {
            ObjectPolicy::compile(&self.policy, task_state, device, self.algorithm.name_alg())?
        };
        ensure!(
            policy.auth_value().is_none(),
            "authvalue() is supported only by seal"
        );
        let mut public_area =
            resolve_public_template(&self.algorithm, object_attributes, policy.digest)?;
        if self.ek {
            public_area.unique = Self::ek_unique(public_area.object_type)?;
        }

        let cmd = TpmCreatePrimaryCommand {
            in_sensitive: Tpm2bSensitiveCreate {
                inner: TpmsSensitiveCreate {
                    user_auth,
                    data: Tpm2bSensitiveData::default(),
                },
            },
            in_public: Tpm2bPublic { inner: public_area },
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
            handles: [(primary_handle as u32).into()],
        };

        Ok((cmd, policy))
    }

    fn execute_command(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        device: &mut TpmDevice,
    ) -> Result<()> {
        let (cmd, policy) = self.build_command(task_state, device)?;
        let policy_blob = replay_policy(&policy.common, &policy.paths)?;
        let auth = task_state.auth_for(cmd.handles[0]);

        let resp = task_state.execute(device, &cmd, Some(&auth))?;
        let resp = resp.unmarshal::<TpmCreatePrimaryResponse>()?;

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

        let vhandle = task_state.save_transient(
            device,
            object_handle,
            resp.out_public.inner,
            Tpm2bPublic::default().inner,
            policy_blob,
        )?;
        writeln!(writer, "{vhandle:08x}")?;
        Ok(())
    }
}
