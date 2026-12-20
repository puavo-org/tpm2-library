// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Child object creation and TPMKey output.

use crate::{
    cli::Task,
    command::common::{Password, parse_creation_attributes, resolve_public_template},
    command::credential::{AttestationKey, Enrollment},
    command::ek::EndorsementKey,
    command::policy::{self, ObjectPolicy, PolicyArg},
    error::device_err,
    io::{write_binary, write_key_data, write_object},
    task::{TaskContext, TaskState},
};
use anyhow::Result;

use argh::FromArgs;
use std::path::PathBuf;
use tpm2_crypto::TpmPublicTemplate;
use tpm2_device::TpmDevice;
use tpm2_protocol::{
    basic::TpmHandle,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bPublic, Tpm2bSensitiveCreate, Tpm2bSensitiveData, TpmCc,
        TpmaObject, TpmlPcrSelection, TpmsSensitiveCreate,
    },
    frame::{TpmCreateCommand, TpmCreateResponse},
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};

/// Create a child object and write a TPMKey file.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "create", help_triggers("-h", "--help", "help"))]
pub struct Create {
    /// parent handle (eight hexadecimal digits)
    #[argh(positional)]
    parent: crate::handle::ObjectHandle,

    /// object algorithm, e.g., ecc-nist-p256:sha256
    #[argh(positional)]
    pub algorithm: TpmPublicTemplate,

    /// create a restricted RSA or ECC attestation key
    #[argh(switch)]
    ak: bool,

    /// create an attestation key and an enrollment file for it
    #[argh(option)]
    enrollment: Option<PathBuf>,

    /// description to store in the TPMKey file
    #[argh(option)]
    pub description: Option<String>,

    /// PEM output file (default: standard output)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,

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

impl Task for Create {
    fn validate(&self) -> Result<()> {
        if self.is_ak() {
            AttestationKey::validate_parameters(
                self.algorithm.name_alg(),
                self.algorithm.public_parms(),
            )?;
        }
        anyhow::ensure!(
            self.enrollment.is_none() || self.enrollment != self.output,
            "separate key and enrollment files required"
        );
        policy::validate(&self.policy)
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        self.create_object(task_state, writer, device)
    }
}

impl Create {
    fn is_ak(&self) -> bool {
        self.ak || self.enrollment.is_some()
    }

    /// Reads the EK certificate of the parent and checks that it certifies
    /// the parent.
    fn ek_certificate(
        task_state: &mut TaskState,
        device: &mut TpmDevice,
        parent: TpmHandle,
    ) -> Result<Vec<u8>> {
        let (ek, _) = device.read_public(parent).map_err(device_err)?;
        let (certificate, id) =
            EndorsementKey::read_certificate(task_state, device, ek.object_type)?;
        anyhow::ensure!(id == ek.unique, "parent does not match its EK certificate");
        Ok(certificate)
    }

    /// Builds the TPM2_Create command by parsing arguments and resolving policies.
    ///
    /// # Errors
    ///
    /// Returns an error if parsing arguments, handling sensitive data, or resolving the policy fails.
    fn build_create_command(
        &self,
        task_state: &mut TaskState,
        device: &mut TpmDevice,
        parent_handle: TpmHandle,
    ) -> Result<(TpmCreateCommand, ObjectPolicy, bool)> {
        let user_auth = Tpm2bAuth::try_from(self.password.as_deref().unwrap_or_default())?;
        let mut object_attributes = parse_creation_attributes(
            self.password.is_some(),
            !self.policy.is_empty(),
            self.lock,
            &self.algorithm,
        )?;
        if self.is_ak() {
            object_attributes |= TpmaObject::RESTRICTED;
        }

        let policy =
            ObjectPolicy::compile(&self.policy, task_state, device, self.algorithm.name_alg())?;
        anyhow::ensure!(
            policy.auth_value().is_none(),
            "authvalue() is supported only by seal"
        );
        let public_area =
            resolve_public_template(&self.algorithm, object_attributes, policy.digest)?;

        let create_cmd = TpmCreateCommand {
            in_sensitive: Tpm2bSensitiveCreate {
                inner: TpmsSensitiveCreate {
                    user_auth,
                    data: Tpm2bSensitiveData::default(),
                },
            },
            in_public: Tpm2bPublic { inner: public_area },
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
            handles: [parent_handle],
        };

        Ok((create_cmd, policy, user_auth.is_empty()))
    }

    fn create_object(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        device: &mut TpmDevice,
    ) -> Result<()> {
        let (parent_phys_handle, _, auth) =
            task_state.resolve_auth(device, self.parent.into(), TpmCc::Create)?;
        let certificate = match self.enrollment {
            Some(_) => Some(Self::ek_certificate(
                task_state,
                device,
                parent_phys_handle,
            )?),
            None => None,
        };

        let (create_cmd, policy, empty_auth) =
            self.build_create_command(task_state, device, parent_phys_handle)?;

        let resp = task_state.execute(device, &create_cmd, Some(&auth))?;
        let resp = resp.unmarshal::<TpmCreateResponse>()?;

        let tpm_key = TpmKeyFile::from_parts(
            TpmKeyType::Loadable,
            parent_phys_handle,
            &resp.out_public,
            &resp.out_private,
            None,
        )?
        .with_empty_auth(empty_auth)
        .with_description(self.description.clone())
        .with_policy(policy.common)
        .with_auth_policy(policy.paths);

        if let (Some(path), Some(certificate)) = (&self.enrollment, certificate) {
            let enrollment = Enrollment {
                public: write_object(&resp.out_public)?,
                certificate,
            };
            write_binary(writer, Some(path), enrollment.encode().as_bytes())?;
        }
        write_key_data(writer, &tpm_key, self.output.as_deref())
    }
}
