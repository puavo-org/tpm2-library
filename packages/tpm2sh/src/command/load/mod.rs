// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

pub(super) mod policy;
use crate::{
    cli::Task,
    handle::Parent,
    io::read_key_input,
    task::{Auth, TaskContext},
};
use anyhow::{Context, Result, anyhow};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_protocol::{
    TpmUnmarshal,
    data::{Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic, TpmAlgId, TpmCc},
    frame::{TpmLoadCommand, TpmLoadResponse},
};
use tpm2_tpmkey::{TpmKeyAuthPolicy, TpmKeyFile, TpmKeyPolicyCommand};
use tpm2_vtpm::{MAX_POLICY_COMMANDS, VtpmError, VtpmPolicyCommand};

pub(super) fn replay_policy(
    commands: &[TpmKeyPolicyCommand],
    paths: &[TpmKeyAuthPolicy],
    alg: TpmAlgId,
) -> Result<Vec<VtpmPolicyCommand>> {
    let mut common = commands.iter();
    let policy_or = if paths.is_empty() {
        None
    } else {
        let prefix = common.next().context("missing policy prefix")?;
        (prefix.cc() == TpmCc::PolicyOr).then_some(prefix)
    };
    let replay = paths
        .iter()
        .flat_map(|path| path.policy().iter().chain(policy_or))
        .chain(common);
    let count = replay.clone().count();
    if count > MAX_POLICY_COMMANDS {
        return Err(VtpmError::TooManyPolicies(count).into());
    }
    let mut policy = Vec::with_capacity(count);
    for cmd in replay {
        policy.push(VtpmPolicyCommand::from_parts(cmd.cc(), cmd.body(), alg)?);
    }
    Ok(policy)
}

#[cfg(target_os = "linux")]
/// The `blobauth` length decoded from hex by the kernel.
pub(crate) const KERNEL_BLOBAUTH_HEX_SIZE: usize = 20;
#[cfg(target_os = "linux")]
/// The longest `blobauth` passed verbatim to the kernel.
pub(crate) const KERNEL_BLOBAUTH_MAX_SIZE: usize = 64;

#[cfg(target_os = "linux")]
/// Returns `true` if `bytes` can be passed verbatim as `blobauth`.
pub(crate) fn fits_kernel_blobauth(bytes: &[u8]) -> bool {
    bytes.len() <= KERNEL_BLOBAUTH_MAX_SIZE
        && bytes.len() != 2 * KERNEL_BLOBAUTH_HEX_SIZE
        && bytes.iter().all(u8::is_ascii_graphic)
}

/// Load an object from a PEM/DER TPMKey.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "load",
    usage = "[options] <parent>",
    help_triggers("-h", "--help", "help")
)]
pub struct Load {
    /// TPMKey file (default: stdin)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// parent handle, owner, endorsement or platform
    #[argh(positional)]
    parent: Parent,

    #[cfg(target_os = "linux")]
    /// load a trusted key into the kernel keyring
    #[argh(option, arg_name = "name")]
    pub kernel: Option<String>,

    #[cfg(target_os = "linux")]
    /// read the trusted key password from a command
    #[argh(option, arg_name = "command")]
    password_cmd: Option<tpm2_cli::SecretCommand>,

    #[cfg(target_os = "linux")]
    /// object password encoding: text (default) or hex
    #[argh(option, arg_name = "format")]
    password_format: Option<crate::command::common::PasswordFormat>,

    #[cfg(target_os = "linux")]
    /// require a trusted key that needs no password
    #[argh(switch)]
    no_password: bool,
}

impl Task for Load {
    #[cfg(target_os = "linux")]
    fn validate(&self) -> Result<()> {
        if self.kernel.is_none() || self.no_password {
            anyhow::ensure!(
                self.password_cmd.is_none() && self.password_format.is_none(),
                "password options require --kernel without --no-password"
            );
            anyhow::ensure!(
                !self.no_password || self.kernel.is_some(),
                "--no-password requires --kernel"
            );
        } else {
            anyhow::ensure!(
                self.input.is_some() || self.password_cmd.is_some(),
                "use --input, --no-password or --password-cmd with --kernel"
            );
        }
        Ok(())
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let tpm_key = Self::read_key(self.input.as_deref())?;

        let signer = policy::check_authority(&tpm_key)?;
        #[cfg(target_os = "linux")]
        if let Some(name) = &self.kernel {
            return self.load_kernel_key(tpm_key, name, writer, signer.as_ref());
        }

        let public: Tpm2bPublic = Self::unmarshal_exact(tpm_key.public())?;
        let paths = tpm_key.auth_policy().unwrap_or_default();
        if !paths.is_empty() && signer.is_none() {
            let prefix = tpm_key.policy().first().context("missing PolicyOR")?;
            policy::KernelPolicy::new(public.name_alg)?.policy_or(prefix.body(), paths)?;
        }
        let policy_blob = replay_policy(tpm_key.policy(), paths, public.name_alg)?;

        let private: Tpm2bPrivate = Self::unmarshal_exact(tpm_key.private())?;

        let (device, task_state) = context.parts()?;
        let command = if tpm_key.secret().is_none() {
            TpmCc::Load
        } else {
            TpmCc::Import
        };
        let (parent_handle, parent_public, mut auth) =
            task_state.resolve_parent(device, self.parent, command, Clone::clone)?;

        let cmd = if let Some(secret) = tpm_key.secret() {
            let (in_sym_seed, rest) = Tpm2bEncryptedSecret::unmarshal(secret)
                .map_err(|_| anyhow!("invalid TPM2B_ENCRYPTED_SECRET in secret field"))?;
            if !rest.is_empty() {
                return Err(anyhow!("trailing data in secret field"));
            }

            let load = task_state.import_key(
                device,
                parent_handle,
                public,
                private,
                &in_sym_seed,
                &auth,
            )?;
            if let Auth::Policy(session, _) = auth {
                task_state.remove_session(device, session)?;
                auth = task_state
                    .resolve_auth(device, self.parent.handle(), TpmCc::Load)?
                    .2;
            }
            load
        } else {
            TpmLoadCommand {
                in_private: private,
                in_public: public,
                handles: [parent_handle],
            }
        };
        let response = task_state.execute(device, &cmd, Some(&auth))?;
        let object_handle = response.unmarshal::<TpmLoadResponse>()?.handles[0];
        task_state.track(device, object_handle)?;

        task_state.publish_transient(
            device,
            writer,
            object_handle,
            cmd.in_public.inner,
            parent_public,
            policy_blob,
        )
    }

    #[cfg(target_os = "linux")]
    fn is_local(&self) -> bool {
        self.kernel.is_some()
    }
}

impl Load {
    #[cfg(target_os = "linux")]
    fn load_kernel_key(
        &self,
        tpm_key: TpmKeyFile,
        name: &str,
        writer: &mut dyn std::io::Write,
        signer: Option<&tpm2_vtpm::VtpmPolicyAuthorizeCommand>,
    ) -> Result<()> {
        use crate::host::command::load::add_trusted_key;
        use tpm2_protocol::data::{TpmHt, TpmaObject};
        use tpm2_tpmkey::TpmKeyType;

        if tpm_key.kind() != TpmKeyType::SealedData {
            return Err(anyhow!("kernel trusted keys require sealed data"));
        }

        if matches!(self.parent, Parent::Object(_))
            && TpmHt::from_handle(self.parent.handle().value()) != Some(TpmHt::Persistent)
        {
            return Err(anyhow!(
                "kernel trusted keys require a persistent or hierarchy parent"
            ));
        }

        if tpm_key.secret().is_some() {
            return Err(anyhow!("kernel trusted keys do not support import secrets"));
        }

        if tpm_key.rsa_parent() {
            return Err(anyhow!("kernel trusted keys do not support RSA parents"));
        }

        let public: Tpm2bPublic = Self::unmarshal_exact(tpm_key.public())?;
        let public = public.inner;
        let uses_auth = if tpm_key.policy().is_empty() {
            if !public
                .object_attributes
                .contains(TpmaObject::USER_WITH_AUTH)
            {
                return Err(anyhow!("sealed object requires a policy"));
            }
            true
        } else {
            policy::KernelPolicy::check(&public, &tpm_key, signer)?
        };

        let password = if uses_auth && !tpm_key.empty_auth() {
            anyhow::ensure!(!self.no_password, "trusted key requires a password");
            Some(tpm2_cli::read_secret(
                self.password_cmd.as_ref(),
                "Trusted key password: ",
                None,
                tpm2_crypto::TpmHash::try_from(public.name_alg)?.size(),
                self.password_format == Some(crate::command::common::PasswordFormat::Hex),
            )?)
        } else {
            anyhow::ensure!(
                self.password_cmd.is_none() && self.password_format.is_none(),
                "trusted key does not require a password"
            );
            None
        };
        let auth = password.as_ref().map_or(&[][..], |bytes| bytes.as_slice());
        let serial = add_trusted_key(name, tpm_key.with_parent(self.parent.handle()), auth)?;
        writeln!(writer, "{serial}")?;
        Ok(())
    }

    pub(super) fn read_key(input: Option<&std::path::Path>) -> Result<TpmKeyFile> {
        let bytes = read_key_input(input)?;
        TpmKeyFile::from_bytes(&bytes).map_err(Into::into)
    }

    pub(super) fn unmarshal_exact<T: TpmUnmarshal>(bytes: &[u8]) -> Result<T> {
        let (value, rest) = T::unmarshal(bytes)?;
        anyhow::ensure!(rest.is_empty(), "malformed data");
        Ok(value)
    }
}
