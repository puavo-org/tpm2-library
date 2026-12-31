// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    command::policy::ObjectPolicy,
    handle::{NamedHierarchy, Parent, parse_handle},
    pcr::read_all_pcrs,
    task::{Auth, TaskState},
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::FromStr,
};
use tpm2_crypto::{TpmHash, TpmPublicTemplate};
use tpm2_device::TpmDevice;
use tpm2_policy_language::TpmPolicyContext;
use tpm2_protocol::{
    basic::TpmHandle,
    constant::MAX_DIGEST_SIZE,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bPublic, Tpm2bSensitiveCreate, TpmCc, TpmRh,
        TpmaObject, TpmlPcrSelection, TpmsSensitiveCreate, TpmtPublic, TpmtSymDefObject,
    },
    frame::{TpmCreateCommand, TpmCreateResponse},
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};
use zeroize::Zeroizing;

pub(super) fn check_digest_size(digest: &[u8], hash: TpmHash) -> Result<()> {
    let size = hash.size();
    ensure!(
        digest.len() == size,
        "expected a {size}-byte {hash} digest, got {} bytes",
        digest.len()
    );
    Ok(())
}

pub struct HexInput<const LIMIT: usize>(Zeroizing<Vec<u8>>);

pub type Password = HexInput<MAX_DIGEST_SIZE>;

impl<const LIMIT: usize> FromStr for HexInput<LIMIT> {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        ensure!(input.len() <= 2 * LIMIT, "input exceeds {LIMIT} bytes");
        let mut bytes = Zeroizing::new(vec![0; input.len() / 2]);
        hex::decode_to_slice(input, &mut bytes).map_err(|_| anyhow!("invalid hexadecimal data"))?;
        Ok(Self(bytes))
    }
}

impl<const LIMIT: usize> std::ops::Deref for HexInput<LIMIT> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl<const LIMIT: usize> fmt::Debug for HexInput<LIMIT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Clone, Copy)]
pub(super) enum ObjectAuth {
    Empty,
    Password,
    Policy,
    PolicyAndPassword,
    PasswordOrPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "kebab-case")]
pub(super) enum PasswordFormat {
    Text,
    Hex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "kebab-case")]
pub(super) enum PolicyMode {
    Only,
    OrPassword,
}

impl ObjectAuth {
    pub fn new(
        mut policies: impl ExactSizeIterator<Item = bool>,
        no_password: bool,
        policy_mode: Option<PolicyMode>,
    ) -> Result<Self> {
        if policies.len() == 0 {
            ensure!(policy_mode.is_none(), "--policy-mode requires --policy");
            return Ok(if no_password {
                Self::Empty
            } else {
                Self::Password
            });
        }
        ensure!(
            !no_password,
            "--no-password cannot be combined with --policy"
        );
        if policies.any(|requires_password| requires_password) {
            ensure!(
                policies.len() == 0,
                "place authvalue() last, outside any or group"
            );
            ensure!(
                policy_mode != Some(PolicyMode::OrPassword),
                "--policy-mode or-password conflicts with authvalue()"
            );
            Ok(Self::PolicyAndPassword)
        } else if policy_mode == Some(PolicyMode::OrPassword) {
            Ok(Self::PasswordOrPolicy)
        } else {
            Ok(Self::Policy)
        }
    }

    fn needs_password(self) -> bool {
        matches!(
            self,
            Self::Password | Self::PolicyAndPassword | Self::PasswordOrPolicy
        )
    }

    pub fn validate(
        self,
        command: Option<&tpm2_cli::SecretCommand>,
        format: Option<PasswordFormat>,
        stdin_payload: bool,
    ) -> Result<()> {
        if self.needs_password() {
            ensure!(
                !stdin_payload || command.is_some(),
                "password and payload cannot both use stdin; specify --input or --password-cmd"
            );
        } else {
            ensure!(
                command.is_none() && format.is_none(),
                "password options require password authorization"
            );
        }
        Ok(())
    }

    pub fn read(
        self,
        command: Option<&tpm2_cli::SecretCommand>,
        format: Option<PasswordFormat>,
        limit: usize,
    ) -> Result<Tpm2bAuth> {
        if !self.needs_password() {
            return Ok(Tpm2bAuth::default());
        }
        let bytes = tpm2_cli::read_secret(
            command,
            "New TPM object password: ",
            Some("Confirm new TPM object password: "),
            limit,
            format == Some(PasswordFormat::Hex),
        )
        .context("reading TPM object password")?;
        Ok(Tpm2bAuth::try_from(bytes.as_slice())?)
    }

    pub fn attributes(self, lock: bool) -> TpmaObject {
        let auth = match self {
            Self::Empty | Self::Password => TpmaObject::USER_WITH_AUTH,
            Self::Policy | Self::PolicyAndPassword => TpmaObject::ADMIN_WITH_POLICY,
            Self::PasswordOrPolicy => TpmaObject::USER_WITH_AUTH | TpmaObject::ADMIN_WITH_POLICY,
        };
        if lock { auth } else { auth | TpmaObject::NO_DA }
    }

    pub fn creation_attributes(self, lock: bool, alg: &TpmPublicTemplate) -> TpmaObject {
        self.attributes(lock)
            | alg.usage_attributes()
            | TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
    }
}

fn parse_handle_target(s: &str) -> Result<TpmHandle, String> {
    let hierarchy = match s.parse::<NamedHierarchy>() {
        Ok(hierarchy) => TpmRh::from(hierarchy),
        Err(_) => return parse_handle(s).map_err(|e| e.to_string()),
    };
    Ok(hierarchy.value().into())
}

#[derive(Debug)]
pub struct HandleAuth {
    handle: TpmHandle,
    hmac: bool,
    hex: bool,
    command: tpm2_cli::SecretCommand,
}

impl FromStr for HandleAuth {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, String> {
        let (target, command) = input
            .split_once('=')
            .ok_or("expected handle[:hmac][:hex]=command")?;
        let (target, hex) = target
            .strip_suffix(":hex")
            .map_or((target, false), |s| (s, true));
        let (target, hmac) = target
            .strip_suffix(":hmac")
            .map_or((target, false), |s| (s, true));
        Ok(Self {
            handle: parse_handle_target(target)?,
            hmac,
            hex,
            command: command.parse()?,
        })
    }
}

impl HandleAuth {
    pub(crate) fn validate_targets(entries: &[Self]) -> Result<()> {
        let mut handles = HashSet::new();
        for entry in entries {
            ensure!(
                handles.insert(entry.handle),
                "duplicate --auth-cmd for handle {:08x}",
                entry.handle.value()
            );
        }
        Ok(())
    }
    pub(super) fn is_owner_hmac(&self) -> bool {
        self.handle.value() == TpmRh::Owner.value() && self.hmac
    }

    pub(super) fn read_value(&self) -> Result<Tpm2bAuth> {
        let bytes = self.command.read(MAX_DIGEST_SIZE, self.hex)?;
        Ok(Tpm2bAuth::try_from(bytes.as_slice())?)
    }

    pub(crate) fn resolve(&self) -> Result<(TpmHandle, Auth)> {
        let value = self
            .read_value()
            .with_context(|| format!("reading authorization for {:08x}", self.handle.value()))?;
        let auth = if self.hmac {
            Auth::Hmac(value)
        } else {
            Auth::Password(value)
        };
        Ok((self.handle, auth))
    }
}

fn parse_auth(s: &str) -> Result<(TpmHandle, Auth), String> {
    let (handle_str, auth_str) = s
        .split_once(':')
        .ok_or("expected handle:hex or handle:hmac:hex")?;
    let handle = parse_handle_target(handle_str.trim())?;
    let auth_str = auth_str.trim();
    let auth = if let Some(hex) = auth_str.strip_prefix("hmac:") {
        let value = parse_password(hex).map_err(|e| e.to_string())?;
        if value.as_ref().iter().all(|&byte| byte == 0) {
            return Err("HMAC requires a nonzero authorization value".to_string());
        }
        Auth::Hmac(value)
    } else {
        Auth::Password(parse_password(auth_str).map_err(|e| e.to_string())?)
    };

    Ok((handle, auth))
}

/// Builds a map of handle-specific authorizations.
///
/// # Errors
///
/// Returns an error if an authorization command fails or the environment
/// contains a malformed authorization entry.
pub fn build_auth_map(
    auth_entries: impl IntoIterator<Item = HandleAuth>,
) -> Result<HashMap<TpmHandle, Auth>> {
    let mut map = HashMap::new();

    match std::env::var("TPM2SH_AUTH").map(Zeroizing::new) {
        Ok(value) if !value.trim().is_empty() => {
            let (handle, auth) =
                parse_auth(&value).map_err(|e| anyhow!("invalid TPM2SH_AUTH: {e}"))?;
            map.insert(handle, auth);
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("invalid UTF-8 in TPM2SH_AUTH"),
    }

    for entry in auth_entries {
        let (handle, auth) = entry.resolve()?;
        map.insert(handle, auth);
    }

    Ok(map)
}

fn parse_password(hex: &str) -> Result<Tpm2bAuth> {
    let password: Password = hex.parse().context("invalid password")?;
    Ok(Tpm2bAuth::try_from(&*password)?)
}

pub(super) fn policy_context(device: &mut TpmDevice) -> Result<TpmPolicyContext> {
    TpmPolicyContext::new(HashMap::new(), read_all_pcrs(device)?).context("policy")
}

pub use tpm2_cli::{default_symmetric, storage_primary_template};

pub(super) struct PreparedChild {
    pub kind: TpmKeyType,
    pub sensitive: TpmsSensitiveCreate,
    pub public: TpmtPublic,
    pub policy: ObjectPolicy,
}

/// The TPM uses the physical handle; the key file records the requested parent.
pub(super) struct ChildParent {
    logical_handle: TpmHandle,
    pub physical_handle: TpmHandle,
    auth: Auth,
}

impl ChildParent {
    pub fn resolve(state: &mut TaskState, device: &mut TpmDevice, parent: Parent) -> Result<Self> {
        let (physical_handle, (), auth) =
            state.resolve_parent(device, parent, TpmCc::Create, |_| ())?;
        Ok(Self {
            logical_handle: parent.handle(),
            physical_handle,
            auth,
        })
    }

    pub fn create(
        &self,
        state: &mut TaskState,
        device: &mut TpmDevice,
        child: PreparedChild,
    ) -> Result<TpmKeyFile> {
        let empty_auth = child.sensitive.user_auth.is_empty();
        let response = {
            let command = TpmCreateCommand {
                handles: [self.physical_handle],
                in_sensitive: Tpm2bSensitiveCreate {
                    inner: child.sensitive,
                },
                in_public: Tpm2bPublic {
                    inner: child.public,
                },
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            };
            state.execute(device, &command, Some(&self.auth))?
        };
        let response = response.unmarshal::<TpmCreateResponse>()?;
        Ok(TpmKeyFile::from_parts(
            child.kind,
            self.logical_handle,
            &response.out_public,
            &response.out_private,
            None,
        )?
        .with_empty_auth(empty_auth)
        .with_policy(child.policy.common)
        .with_auth_policy(child.policy.paths))
    }
}

/// Applies attributes, policy and wrapping defaults to a public template.
///
/// Restricted storage parents get AES-128-CFB wrapping. Other objects keep a
/// NULL symmetric definition.
#[must_use]
pub fn configure_public_template(
    template: &TpmPublicTemplate,
    attributes: TpmaObject,
    auth_policy: Tpm2bDigest,
) -> TpmPublicTemplate {
    let symmetric = if template.is_storage_parent() {
        default_symmetric()
    } else {
        TpmtSymDefObject::default()
    };

    template
        .clone()
        .with_object_attributes(attributes)
        .with_auth_policy(auth_policy)
        .with_symmetric(symmetric)
}

/// Constructs a `TpmtPublic` structure from a template, attributes, and policy.
///
/// # Errors
///
/// Returns an error if the template conversion fails.
pub fn resolve_public_template(
    template: &TpmPublicTemplate,
    attributes: TpmaObject,
    auth_policy: Tpm2bDigest,
) -> Result<TpmtPublic> {
    let template = configure_public_template(template, attributes, auth_policy);
    Ok((&template).try_into()?)
}
