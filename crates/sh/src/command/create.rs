// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Child object creation and TPMKey output.

use crate::{
    cli::Task,
    command::common::{Password, create_child, parse_creation_attributes, resolve_public_template},
    command::credential::{AttestationKey, Enrollment},
    command::ek::EndorsementKey,
    command::policy::{self, ObjectPolicy, PolicyArg},
    error::device_err,
    io::{KeyOutput, check_new_file, encode_key, write_binary, write_key_data},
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
    frame::TpmCreateCommand,
};
use tpm2_tpmkey::TpmKeyType;

/// Create a child object.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "create",
    usage = "[options] <parent> <algorithm>",
    help_triggers("-h", "--help", "help")
)]
pub struct Create {
    /// parent handle (8 hex digits)
    #[argh(positional)]
    parent: crate::handle::ObjectHandle,

    /// object template, e.g. ecc-nist-p256:sha256
    #[argh(positional)]
    pub algorithm: TpmPublicTemplate,

    /// create an attestation key
    #[argh(switch)]
    ak: bool,

    /// write an enrollment request (implies --ak)
    #[argh(option, arg_name = "file")]
    enrollment: Option<PathBuf>,

    /// TPMKey description
    #[argh(option)]
    pub description: Option<String>,

    /// PEM output file (default: stdout)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,

    /// new object password (hex)
    #[argh(option, arg_name = "hex")]
    pub password: Option<Password>,

    /// expression or hash:key.pem:expression (repeatable)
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
        task_state: &TaskState,
        device: &mut TpmDevice,
        parent_handle: TpmHandle,
    ) -> Result<(TpmCreateCommand, ObjectPolicy)> {
        let mut object_attributes = parse_creation_attributes(
            self.password.is_some(),
            !self.policy.is_empty(),
            self.lock,
            &self.algorithm,
        );
        if self.is_ak() {
            object_attributes |= TpmaObject::RESTRICTED;
        }

        let policy =
            ObjectPolicy::compile(&self.policy, task_state, device, self.algorithm.name_alg())?;
        let public_area =
            resolve_public_template(&self.algorithm, object_attributes, policy.key_digest()?)?;

        let create_cmd = TpmCreateCommand {
            in_sensitive: Tpm2bSensitiveCreate {
                inner: TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::try_from(self.password.as_deref().unwrap_or_default())?,
                    data: Tpm2bSensitiveData::default(),
                },
            },
            in_public: Tpm2bPublic { inner: public_area },
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
            handles: [parent_handle],
        };

        Ok((create_cmd, policy))
    }

    fn create_object(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        device: &mut TpmDevice,
    ) -> Result<()> {
        let (parent_phys_handle, _, auth) =
            task_state.resolve_auth(device, self.parent.into(), TpmCc::Create)?;
        let enrollment = match &self.enrollment {
            Some(path) => Some((
                path,
                Self::ek_certificate(task_state, device, parent_phys_handle)?,
            )),
            None => None,
        };

        let (mut create_cmd, policy) =
            self.build_create_command(task_state, device, parent_phys_handle)?;

        let tpm_key = create_child(
            task_state,
            device,
            &mut create_cmd,
            &auth,
            TpmKeyType::Loadable,
            self.parent.into(),
        )?
        .with_description(self.description.clone())
        .with_policy(policy.common)
        .with_auth_policy(policy.paths);

        let output = self.output.as_deref();
        if let Some((path, certificate)) = enrollment {
            for dest in std::iter::once(path.as_path()).chain(output) {
                check_new_file(dest)?;
            }
            let pem = encode_key(&tpm_key)?;
            let enrollment = Enrollment {
                public: tpm_key.public().to_vec(),
                certificate,
            };
            let request = enrollment.encode();
            write_binary(writer, Some(path), request.as_bytes())?;
            let key_output = match output {
                Some(path) => KeyOutput::NewFile(path),
                None => KeyOutput::Stream(writer),
            };
            return key_output.write(pem.as_bytes());
        }
        write_key_data(writer, &tpm_key, output)
    }
}
