// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

pub(super) mod policy;
#[cfg(target_os = "linux")]
use crate::command::common::SealedPassword;
use crate::{
    cli::Task,
    command::common::create_storage_primary,
    handle::Parent,
    io::read_key_input,
    task::{Auth, TaskContext},
};
use anyhow::{Context, Result, anyhow};
use argh::FromArgs;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use tpm2_protocol::data::TpmHt;
use tpm2_protocol::{
    TpmUnmarshal,
    data::{Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic, TpmCc, TpmtPublic},
    frame::{TpmLoadCommand, TpmLoadResponse},
};
use tpm2_tpmkey::{TpmKeyAuthPolicy, TpmKeyError, TpmKeyFile, TpmKeyPolicyCommand};
use tpm2_vtpm::{MAX_POLICY_COMMANDS, VtpmError, VtpmPolicyCommand};

pub(super) fn replay_policy(
    commands: &[TpmKeyPolicyCommand],
    paths: &[TpmKeyAuthPolicy],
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
        policy.push(VtpmPolicyCommand::from_parts(cmd.cc(), cmd.body())?);
    }
    Ok(policy)
}

/// The `blobauth` length decoded from hex by the kernel.
pub(super) const KERNEL_BLOBAUTH_HEX_SIZE: usize = 20;
/// The longest `blobauth` passed verbatim to the kernel.
pub(super) const KERNEL_BLOBAUTH_MAX_SIZE: usize = 64;
#[cfg(target_os = "linux")]
const KERNEL_BLOB_MAX_SIZE: usize = 2048;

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
    /// password for --kernel (hex or file:PATH)
    #[argh(option)]
    pub password: Option<SealedPassword>,
}

impl Task for Load {
    #[cfg(target_os = "linux")]
    fn validate(&self) -> Result<()> {
        if self.password.is_some() && self.kernel.is_none() {
            return Err(anyhow!("--password requires --kernel"));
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

        let public = Self::parse_public(tpm_key.public())?;
        let paths = tpm_key.auth_policy().unwrap_or_default();
        if !paths.is_empty() && signer.is_none() {
            let prefix = tpm_key.policy().first().context("missing PolicyOR")?;
            policy::KernelPolicy::new(public.name_alg)?.policy_or(prefix.body(), paths)?;
        }
        let policy_blob = replay_policy(tpm_key.policy(), paths)?;

        let private = Self::parse_private(tpm_key.private())?;

        let (device, task_state) = context.parts()?;
        let (parent_handle, parent_public, mut auth) = match self.parent {
            Parent::Hierarchy(hierarchy) => {
                // The hierarchy names the parent in the cache.
                let handle = create_storage_primary(task_state, device, hierarchy)?;
                (handle, TpmtPublic::default(), Auth::default())
            }
            Parent::Object(parent) => {
                let command = if tpm_key.secret().is_none() {
                    TpmCc::Load
                } else {
                    TpmCc::Import
                };
                task_state.resolve_auth_with(device, parent.into(), command, |public| {
                    Ok(public.clone())
                })?
            }
        };

        let object_private = if let Some(secret) = tpm_key.secret() {
            let (in_sym_seed, rest) = Tpm2bEncryptedSecret::unmarshal(secret)
                .map_err(|_| anyhow!("invalid TPM2B_ENCRYPTED_SECRET in secret field"))?;
            if !rest.is_empty() {
                return Err(anyhow!("trailing data in secret field"));
            }

            task_state.import_key(
                device,
                parent_handle,
                &public,
                &private,
                &in_sym_seed,
                &auth,
            )?
        } else {
            private
        };
        if tpm_key.secret().is_some()
            && let Auth::Policy(session) = auth
        {
            task_state.remove_session(device, session)?;
            auth = task_state
                .resolve_auth(device, self.parent.handle(), TpmCc::Load)?
                .2;
        }

        let cmd = TpmLoadCommand {
            in_private: object_private,
            in_public: public,
            handles: [parent_handle],
        };
        let response = task_state.execute(device, &cmd, Some(&auth))?;
        let object_handle = response.unmarshal::<TpmLoadResponse>()?.handles[0];
        task_state.track(device, object_handle)?;

        let vhandle = task_state.save_transient(
            device,
            object_handle,
            cmd.in_public.inner,
            parent_public,
            policy_blob,
        )?;

        writeln!(writer, "{vhandle:08x}")?;
        Ok(())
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
        use std::ffi::CString;
        use tpm2_protocol::data::TpmaObject;
        use tpm2_tpmkey::TpmKeyType;
        use zeroize::Zeroizing;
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

        let public = Self::parse_public(tpm_key.public())?.inner;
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

        let blobauth = Zeroizing::new(match &self.password {
            Some(password) => {
                if matches!(password, SealedPassword::File(_))
                    && !tpm_key.policy().is_empty()
                    && (!uses_auth
                        || public
                            .object_attributes
                            .contains(TpmaObject::USER_WITH_AUTH))
                {
                    return Err(anyhow!(
                        "expected a policy requiring authvalue() without password-only access"
                    ));
                }
                kernel_blobauth(password.bytes())?
            }
            None if uses_auth && !tpm_key.empty_auth() => {
                return Err(anyhow!("sealed object requires --password"));
            }
            None => String::new(),
        });

        // Strip the optional description for older kernels, but preserve
        // both policy sequences and the original sealed object.
        let der = tpm_key
            .with_parent(self.parent.handle())
            .with_description(None)
            .to_der()?;
        anyhow::ensure!(
            der.len() <= KERNEL_BLOB_MAX_SIZE,
            "kernel TPMKey exceeds {KERNEL_BLOB_MAX_SIZE} bytes"
        );
        let mut payload = Zeroizing::new(format!("load {}", hex::encode(der)));
        if !blobauth.is_empty() {
            payload.push_str(" blobauth=");
            payload.push_str(&blobauth);
        }

        let type_c = CString::new("trusted")
            .map_err(|_| anyhow!("invalid input: type contains null byte"))?;
        let desc_c =
            CString::new(name).map_err(|_| anyhow!("invalid input: name contains null byte"))?;
        let ret = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                type_c.as_ptr(),
                desc_c.as_ptr(),
                payload.as_ptr().cast::<libc::c_void>(),
                payload.len(),
                libc::KEY_SPEC_USER_KEYRING,
            )
        };

        if ret < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENODEV) {
                return Err(error).context(
                    "kernel trusted-key backend unavailable; check CONFIG_TRUSTED_KEYS and CONFIG_TRUSTED_KEYS_TPM",
                );
            }
            return Err(error).context("failed to add trusted key to the user keyring");
        }

        writeln!(writer, "{ret}")?;
        Ok(())
    }

    pub(super) fn read_key(input: Option<&std::path::Path>) -> Result<TpmKeyFile> {
        let bytes = read_key_input(input)?;
        match TpmKeyFile::from_pem(&bytes) {
            Err(TpmKeyError::Pem(_)) => Ok(TpmKeyFile::from_der(&bytes)?),
            result => Ok(result?),
        }
    }

    pub(super) fn parse_public(public: &[u8]) -> Result<Tpm2bPublic> {
        let (public, rest) = Tpm2bPublic::unmarshal(public)?;
        if !rest.is_empty() {
            return Err(anyhow!("malformed data"));
        }
        Ok(public)
    }

    fn parse_private(private: &[u8]) -> Result<Tpm2bPrivate> {
        let (private, rest) = Tpm2bPrivate::unmarshal(private)?;
        if !rest.is_empty() {
            return Err(anyhow!("malformed data"));
        }
        Ok(private)
    }
}

/// Encodes an authorization value as the kernel `blobauth` option.
///
/// The kernel decodes 40 hex digits to 20 bytes, and otherwise copies up to 64
/// bytes of a whitespace-separated option verbatim.
#[cfg(target_os = "linux")]
fn kernel_blobauth(auth: &[u8]) -> Result<String> {
    // The TPM removes trailing zeros from an authValue.
    let len = auth
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index + 1);
    let (auth, _) = auth.split_at(len);

    if auth.len() == KERNEL_BLOBAUTH_HEX_SIZE {
        return Ok(hex::encode(auth));
    }

    if auth.len() <= KERNEL_BLOBAUTH_MAX_SIZE
        && auth.len() != 2 * KERNEL_BLOBAUTH_HEX_SIZE
        && auth.iter().all(u8::is_ascii_graphic)
    {
        return Ok(auth.iter().copied().map(char::from).collect());
    }

    Err(anyhow!(
        "password cannot be passed to the kernel: use {KERNEL_BLOBAUTH_HEX_SIZE} bytes, or \
         printable ASCII of at most {KERNEL_BLOBAUTH_MAX_SIZE} characters other than {}",
        2 * KERNEL_BLOBAUTH_HEX_SIZE
    ))
}
