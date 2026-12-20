// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::Task,
    command::{
        Load,
        common::{SealedPassword, create_storage_primary, default_symmetric},
        policy::{self, ObjectPolicy, PolicyArg},
    },
    handle::Parent,
    io::{read_file_input, write_key_data},
    task::{Auth, TaskContext, TaskState},
};
use anyhow::{Result, ensure};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_crypto::{TpmHash, TpmPublicTemplate};
use tpm2_device::TpmDevice;
use tpm2_protocol::{
    basic::TpmHandle,
    constant::MAX_SENSITIVE_DATA,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bPublic, Tpm2bSensitiveCreate, Tpm2bSensitiveData,
        TpmAlgId, TpmCc, TpmaObject, TpmlPcrSelection, TpmsKeyedhashParms, TpmsSensitiveCreate,
        TpmtKeyedhashScheme, TpmuKeyedhashScheme, TpmuPublicId, TpmuPublicParms,
    },
    frame::{TpmCreateCommand, TpmCreateResponse},
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};

/// Seal data and write a TPMKey file.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "seal", help_triggers("-h", "--help", "help"))]
pub struct Seal {
    /// parent handle or hierarchy (owner, endorsement or platform)
    #[argh(positional)]
    parent: Parent,

    /// hash algorithm for the object's Name, e.g., sha256
    #[argh(positional, arg_name = "hash")]
    pub hash_algorithm: TpmHash,

    /// data to seal in hexadecimal (instead of reading input)
    #[argh(option)]
    pub data: Option<super::common::HexInput<MAX_SENSITIVE_DATA>>,

    /// data file (default: standard input)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// description to store in the TPMKey file
    #[argh(option)]
    pub description: Option<String>,

    /// PEM output file (default: standard output)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,

    /// authorization value in hexadecimal or file:PATH
    #[argh(option)]
    pub password: Option<SealedPassword>,

    /// policy expression or hash:key.pem:expression
    #[argh(option)]
    policy: Vec<PolicyArg>,

    /// append signed branches to an existing TPMKey offline
    #[argh(option)]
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
                    && self.password.is_none()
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
        self.create_sealed_object(task_state, writer, device)
    }
}

impl Seal {
    /// Resolves the sensitive data to be sealed.
    fn resolve_data(&self) -> Result<Tpm2bSensitiveData> {
        let bytes = match self.data.as_deref() {
            Some(data) => data,
            None => &read_file_input(self.input.as_deref(), MAX_SENSITIVE_DATA)?,
        };
        ensure!(!bytes.is_empty(), "sensitive data missing");
        Ok(Tpm2bSensitiveData::try_from(bytes)?)
    }

    fn build_create_command(
        &self,
        task_state: &mut TaskState,
        device: &mut TpmDevice,
        parent_handle: TpmHandle,
    ) -> Result<(TpmCreateCommand, ObjectPolicy, bool)> {
        let name_alg = TpmAlgId::from(self.hash_algorithm);
        let policy = ObjectPolicy::compile(&self.policy, task_state, device, name_alg)?;
        let auth_value = policy.auth_value();
        let password = self.password.as_ref();
        let bytes = password.map_or(&[][..], SealedPassword::bytes);
        let from_file = matches!(password, Some(SealedPassword::File(_)));
        if let Some(index) = auth_value {
            ensure!(
                index + 1 == policy.common.len(),
                "place authvalue() last, outside any or group"
            );
            ensure!(
                bytes.iter().any(|&b| b != 0),
                "authvalue() requires a nonempty --password"
            );
        } else if !self.policy.is_empty() {
            ensure!(
                !from_file,
                "a password file with --policy requires authvalue()"
            );
        }
        ensure!(
            !from_file || bytes.len() <= self.hash_algorithm.size(),
            "password exceeds the object's Name digest size"
        );
        let user_auth = Tpm2bAuth::try_from(bytes)?;
        let sensitive_data = self.resolve_data()?;
        let mut object_attributes = TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT;
        if !self.lock {
            object_attributes |= TpmaObject::NO_DA;
        }
        if self.policy.is_empty() || (password.is_some() && auth_value.is_none()) {
            object_attributes |= TpmaObject::USER_WITH_AUTH;
        }
        if !self.policy.is_empty() {
            object_attributes |= TpmaObject::ADMIN_WITH_POLICY;
        }

        let symmetric = default_symmetric();

        let unique = TpmuPublicId::KeyedHash(Tpm2bDigest::default());
        let parms = TpmuPublicParms::KeyedHash(TpmsKeyedhashParms {
            scheme: TpmtKeyedhashScheme {
                scheme: TpmAlgId::Null,
                details: TpmuKeyedhashScheme::Null,
            },
        });

        let template = TpmPublicTemplate::new()
            .with_public(unique, parms)?
            .with_name_alg(TpmHash::try_from(name_alg)?)
            .with_object_attributes(object_attributes)
            .with_auth_policy(policy.digest)
            .with_symmetric(symmetric);

        let create_cmd = TpmCreateCommand {
            in_sensitive: Tpm2bSensitiveCreate {
                inner: TpmsSensitiveCreate {
                    user_auth,
                    data: sensitive_data,
                },
            },
            in_public: Tpm2bPublic {
                inner: (&template).try_into()?,
            },
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
            handles: [parent_handle],
        };

        Ok((create_cmd, policy, user_auth.is_empty()))
    }

    fn create_sealed_object(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        device: &mut TpmDevice,
    ) -> Result<()> {
        let (parent_phys_handle, auth, key_parent) = match self.parent {
            Parent::Hierarchy(hierarchy) => {
                let handle = create_storage_primary(task_state, device, hierarchy)?;
                (handle, Auth::default(), self.parent.handle())
            }
            Parent::Object(parent) => {
                let (handle, _, auth) =
                    task_state.resolve_auth(device, parent.into(), TpmCc::Create)?;
                (handle, auth, handle)
            }
        };

        let (create_cmd, policy, empty_auth) =
            self.build_create_command(task_state, device, parent_phys_handle)?;

        let resp = task_state.execute(device, &create_cmd, Some(&auth))?;
        let resp = resp.unmarshal::<TpmCreateResponse>()?;

        let tpm_key = TpmKeyFile::from_parts(
            TpmKeyType::SealedData,
            key_parent,
            &resp.out_public,
            &resp.out_private,
            None,
        )?
        .with_empty_auth(empty_auth)
        .with_policy(policy.common)
        .with_auth_policy(policy.paths)
        .with_description(self.description.clone());

        write_key_data(writer, &tpm_key, self.output.as_deref())
    }
}
