// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::Task,
    command::{
        Load,
        common::{ChildParent, ObjectAuth, PreparedChild},
        policy::{self, ObjectPolicy, PolicyArg},
    },
    handle::Parent,
    io::{read_file_input, write_key_data},
    task::{TaskContext, TaskState},
};
use anyhow::{Result, ensure};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_crypto::{TpmHash, TpmPublicTemplate};
use tpm2_device::TpmDevice;
use tpm2_protocol::{
    constant::MAX_SENSITIVE_DATA,
    data::{Tpm2bSensitiveData, TpmaObject, TpmsSensitiveCreate},
};
use tpm2_tpmkey::TpmKeyType;

/// Seal data in a TPMKey.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "seal",
    usage = "[options] <parent> <hash>",
    help_triggers("-h", "--help", "help")
)]
pub struct Seal {
    /// parent handle, owner, endorsement or platform
    #[argh(positional)]
    parent: Parent,

    /// object name hash, e.g. sha256
    #[argh(positional, arg_name = "hash")]
    pub hash_algorithm: TpmHash,

    /// hex data instead of --input
    #[argh(option, arg_name = "hex")]
    pub data: Option<super::common::HexInput<MAX_SENSITIVE_DATA>>,

    /// data file (default: stdin)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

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

    /// append signed policies to a TPMKey offline
    #[argh(option, arg_name = "file")]
    approve: Option<PathBuf>,

    /// enable dictionary attack protection
    #[argh(switch)]
    pub lock: bool,
}

impl Task for Seal {
    fn validate(&self) -> Result<()> {
        if let Some(data) = &self.data {
            ensure!(
                self.input.is_none(),
                "--data and --input are mutually exclusive"
            );
            ensure!(!data.is_empty(), "empty --data");
        }

        if self.approve.is_some() {
            ensure!(
                self.input.is_none()
                    && self.data.is_none()
                    && self.password_cmd.is_none()
                    && !self.no_password
                    && self.password_format.is_none()
                    && self.policy_mode.is_none()
                    && self.description.is_none()
                    && !self.lock,
                "--approve cannot change sealed data or object attributes"
            );
            let all_signed = self
                .policy
                .iter()
                .all(|arg| matches!(arg, PolicyArg::Signed(_)));
            ensure!(
                !self.policy.is_empty() && all_signed,
                "--approve requires signed --policy arguments"
            );
        } else {
            self.object_auth()?.validate(
                self.password_cmd.as_ref(),
                self.password_format,
                self.input.is_none() && self.data.is_none(),
            )?;
        }
        policy::validate(&self.policy)
    }

    fn is_local(&self) -> bool {
        self.approve.is_some()
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        if let Some(path) = &self.approve {
            let key = Load::read_key(Some(path))?;
            ensure!(
                key.kind() == TpmKeyType::SealedData,
                "--approve requires sealed data"
            );
            ensure!(key.parent() == self.parent.handle(), "parent mismatch");
            let key = policy::approve(&self.policy, key, self.hash_algorithm.into())?;
            return write_key_data(writer, &key, self.output.as_deref());
        }

        let (device, task_state) = context.parts()?;
        let parent = ChildParent::resolve(task_state, device, self.parent)?;
        let child = self.prepare_child(task_state, device)?;
        let key = parent
            .create(task_state, device, child)?
            .with_description(self.description.clone());
        write_key_data(writer, &key, self.output.as_deref())
    }
}

impl Seal {
    fn object_auth(&self) -> Result<ObjectAuth> {
        ObjectAuth::new(
            self.policy.iter().map(PolicyArg::requires_password),
            self.no_password,
            self.policy_mode,
        )
    }

    /// Resolves the sensitive data to be sealed.
    fn resolve_data(&self) -> Result<Tpm2bSensitiveData> {
        let bytes = match self.data.as_deref() {
            Some(data) => data,
            None => &read_file_input(self.input.as_deref(), MAX_SENSITIVE_DATA)?,
        };
        ensure!(!bytes.is_empty(), "sensitive data missing");
        Ok(Tpm2bSensitiveData::try_from(bytes)?)
    }

    fn prepare_child(
        &self,
        task_state: &TaskState,
        device: &mut TpmDevice,
    ) -> Result<PreparedChild> {
        let policy =
            ObjectPolicy::compile(&self.policy, task_state, device, self.hash_algorithm.into())?;
        let auth = self.object_auth()?;
        let user_auth = auth.read(
            self.password_cmd.as_ref(),
            self.password_format,
            self.hash_algorithm.size(),
        )?;
        let sensitive_data = self.resolve_data()?;
        let object_attributes =
            TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT | auth.attributes(self.lock);
        let template = TpmPublicTemplate::new()
            .with_name_alg(self.hash_algorithm)
            .with_object_attributes(object_attributes)
            .with_auth_policy(policy.digest);

        let sensitive = TpmsSensitiveCreate {
            user_auth,
            data: sensitive_data,
        };
        Ok(PreparedChild {
            kind: TpmKeyType::SealedData,
            sensitive,
            public: (&template).try_into()?,
            policy,
        })
    }
}
