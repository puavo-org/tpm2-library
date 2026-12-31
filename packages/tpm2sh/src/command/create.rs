// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Child object creation and TPMKey output.

use crate::{
    cli::Task,
    command::common::{ChildParent, ObjectAuth, PreparedChild, resolve_public_template},
    command::credential::{AttestationKey, Enrollment},
    command::ek::EndorsementKey,
    command::policy::{self, ObjectPolicy, PolicyArg},
    error::device_err,
    handle::Parent,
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
    data::{TpmaObject, TpmsSensitiveCreate},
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
        self.create_object(task_state, writer, device)
    }
}

impl Create {
    fn object_auth(&self) -> Result<ObjectAuth> {
        ObjectAuth::new(
            self.policy.iter().map(PolicyArg::requires_password),
            self.no_password,
            self.policy_mode,
        )
    }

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

    fn prepare_child(
        &self,
        task_state: &TaskState,
        device: &mut TpmDevice,
    ) -> Result<PreparedChild> {
        let auth = self.object_auth()?;
        let mut object_attributes = auth.creation_attributes(self.lock, &self.algorithm);
        if self.is_ak() {
            object_attributes |= TpmaObject::RESTRICTED;
        }

        let policy =
            ObjectPolicy::compile(&self.policy, task_state, device, self.algorithm.name_alg())?;
        let public_area =
            resolve_public_template(&self.algorithm, object_attributes, policy.digest)?;

        let sensitive = TpmsSensitiveCreate {
            user_auth: auth.read(
                self.password_cmd.as_ref(),
                self.password_format,
                tpm2_crypto::TpmHash::try_from(self.algorithm.name_alg())?.size(),
            )?,
            ..Default::default()
        };
        Ok(PreparedChild {
            kind: TpmKeyType::Loadable,
            sensitive,
            public: public_area,
            policy,
        })
    }

    fn create_object(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        device: &mut TpmDevice,
    ) -> Result<()> {
        let parent = ChildParent::resolve(task_state, device, Parent::Object(self.parent))?;
        let enrollment = match &self.enrollment {
            Some(path) => Some((
                path,
                Self::ek_certificate(task_state, device, parent.physical_handle)?,
            )),
            None => None,
        };

        let child = self.prepare_child(task_state, device)?;
        let tpm_key = parent
            .create(task_state, device, child)?
            .with_description(self.description.clone());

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
            return KeyOutput::NoClobber.write(writer, output, pem.as_bytes());
        }
        write_key_data(writer, &tpm_key, output)
    }
}
