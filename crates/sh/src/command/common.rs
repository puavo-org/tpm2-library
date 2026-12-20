// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    command::load::{KERNEL_BLOBAUTH_HEX_SIZE, KERNEL_BLOBAUTH_MAX_SIZE},
    error::device_err,
    handle::parse_handle,
    io::read_bounded,
    pcr::read_all_pcrs,
    task::{Auth, TaskState},
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{collections::HashMap, fmt, fs::File, io::IsTerminal, str::FromStr};
use tpm2_crypto::{TpmCryptoError, TpmHash, TpmPublicTemplate, tpm_make_name};
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_policy_language::{TpmCompiledPolicy, TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::{
    basic::{TpmHandle, TpmUint16, TpmUint32},
    constant::MAX_DIGEST_SIZE,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bName, Tpm2bPublic, Tpm2bSensitiveCreate, TpmAlgId,
        TpmCc, TpmEccCurve, TpmHt, TpmRcBase, TpmRh, TpmaObject, TpmlDigest, TpmlPcrSelection,
        TpmsEccParms, TpmsEccPoint, TpmtEccScheme, TpmtKdfScheme, TpmtPublic, TpmtSymDefObject,
        TpmuPublicId, TpmuPublicParms, TpmuSymKeyBits, TpmuSymMode,
    },
    frame::{
        TpmAuthCommands, TpmCommandValue as TpmCommand, TpmCreatePrimaryCommand,
        TpmCreatePrimaryResponse,
    },
};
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

pub enum SealedPassword {
    Hex(Password),
    File(Zeroizing<Vec<u8>>),
}

impl SealedPassword {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Hex(password) => password,
            Self::File(bytes) => bytes,
        }
    }
}

impl fmt::Debug for SealedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl FromStr for SealedPassword {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let Some(path) = input.strip_prefix("file:") else {
            return Ok(Self::Hex(input.parse().context("invalid hex password")?));
        };
        let file = File::open(path).with_context(|| format!("opening password file {path}"))?;
        ensure!(
            !file.is_terminal(),
            "refusing to read a password from a terminal"
        );
        // Allow a final CRLF before checking the password length.
        let mut bytes = read_bounded(file, KERNEL_BLOBAUTH_MAX_SIZE + 2)?;
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        ensure!(
            !bytes.is_empty()
                && bytes.len() <= KERNEL_BLOBAUTH_MAX_SIZE
                && bytes.len() != 2 * KERNEL_BLOBAUTH_HEX_SIZE
                && bytes.iter().all(u8::is_ascii_graphic),
            "expected 1 to {KERNEL_BLOBAUTH_MAX_SIZE} printable ASCII characters without spaces, except length {}",
            2 * KERNEL_BLOBAUTH_HEX_SIZE
        );
        Ok(Self::File(bytes))
    }
}

fn parse_handle_target(s: &str) -> Result<TpmHandle, String> {
    let hierarchy = match s {
        "owner" => TpmRh::Owner,
        "platform" => TpmRh::Platform,
        "endorsement" => TpmRh::Endorsement,
        "null" => TpmRh::Null,
        "lockout" => TpmRh::Lockout,
        _ => {
            return parse_handle(s)
                .map(TpmHandle::new)
                .map_err(|e| e.to_string());
        }
    };
    Ok(hierarchy.value().into())
}

/// Parses `<handle>:<hex>` or `<handle>:hmac:<hex>`.
///
/// # Errors
///
/// Returns an error when the string is not formatted correctly, the handle is
/// invalid, or the hex value is malformed.
pub fn parse_auth(s: &str) -> Result<(TpmHandle, Auth), String> {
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
/// Returns an error if the `TPM2SH_AUTH` environment variable contains
/// a malformed authorization entry.
pub fn build_auth_map(
    auth_entries: impl IntoIterator<Item = (TpmHandle, Auth)>,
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

    map.extend(auth_entries);

    Ok(map)
}

fn parse_password(hex: &str) -> Result<Tpm2bAuth> {
    let mut bytes = Zeroizing::new([0; MAX_DIGEST_SIZE]);
    let value = bytes
        .get_mut(..hex.len() / 2)
        .with_context(|| format!("password exceeds {MAX_DIGEST_SIZE} bytes"))?;
    hex::decode_to_slice(hex, &mut *value)
        .map_err(|_| anyhow!("password is not a valid hex string"))?;
    Ok(Tpm2bAuth::try_from(&*value)?)
}

fn parse_auth_attributes(has_password: bool, has_policy: bool, lock: bool) -> TpmaObject {
    let mut attributes = TpmaObject::empty();

    if !lock {
        attributes |= TpmaObject::NO_DA;
    }
    if has_password || !has_policy {
        attributes |= TpmaObject::USER_WITH_AUTH;
    }
    if has_policy {
        attributes |= TpmaObject::ADMIN_WITH_POLICY;
    }

    attributes
}

/// Creates object attributes for `TPM2_Create` / `TPM2_CreatePrimary`.
///
/// Usage bits (`DECRYPT`, `SIGN_ENCRYPT`, `RESTRICTED`) come from the
/// algorithm string. Created objects also get `FIXED_TPM`, `FIXED_PARENT`,
/// and `SENSITIVE_DATA_ORIGIN`.
///
/// # Errors
///
/// Returns an error when attribute construction fails.
pub fn parse_creation_attributes(
    has_password: bool,
    has_policy: bool,
    lock: bool,
    alg: &TpmPublicTemplate,
) -> Result<TpmaObject> {
    let mut attributes =
        TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT | TpmaObject::SENSITIVE_DATA_ORIGIN;
    attributes |= parse_auth_attributes(has_password, has_policy, lock);
    attributes |= alg.usage_attributes();
    Ok(attributes)
}

/// Creates object attributes for `TPM2_Import`.
///
/// Imported keys are not TPM-generated, so they omit `FIXED_TPM`,
/// `FIXED_PARENT`, and `SENSITIVE_DATA_ORIGIN`. Usage bits come from the
/// algorithm string.
///
/// # Errors
///
/// Returns an error when attribute construction fails.
pub fn parse_import_attributes(
    has_password: bool,
    has_policy: bool,
    lock: bool,
    alg: &TpmPublicTemplate,
) -> Result<TpmaObject> {
    Ok(parse_auth_attributes(has_password, has_policy, lock) | alg.usage_attributes())
}

/// Compiles the policy expressions in order into one digest and command list.
///
/// # Errors
///
/// Returns an error when policy parsing, name resolution, or PCR reading fails.
#[allow(clippy::type_complexity)]
pub(super) fn build_policy_command_list(
    expressions: &[super::policy::PlainPolicy],
    task_state: &mut TaskState,
    device: &mut TpmDevice,
    name_alg: TpmAlgId,
) -> Result<(Tpm2bDigest, Vec<(TpmCommand, TpmAuthCommands)>)> {
    let (digest, commands) = compile_policy(expressions, task_state, device, name_alg)?;
    ensure!(
        !commands
            .iter()
            .any(|(cmd, _)| matches!(cmd, TpmCommand::PolicyAuthValue(_))),
        "authvalue() is supported only by seal"
    );
    Ok((digest, commands))
}

pub(super) fn compile_policy(
    expressions: &[impl AsRef<str>],
    task_state: &mut TaskState,
    device: &mut TpmDevice,
    name_alg: TpmAlgId,
) -> Result<(Tpm2bDigest, Vec<(TpmCommand, TpmAuthCommands)>)> {
    if expressions.is_empty() {
        return Ok((Tpm2bDigest::default(), Vec::new()));
    }
    let context = policy_context(task_state, device)?;
    let compiled = compile_expressions(expressions, name_alg, &context)?;
    let (commands, final_digest) = compiled.into_parts();
    Ok((final_digest, commands))
}

pub(crate) fn policy_or_digest(
    hash: TpmHash,
    list: &TpmlDigest,
) -> Result<Tpm2bDigest, TpmCryptoError> {
    // PolicyOR resets the digest and omits the TPM2B length prefixes.
    let mut hasher = hash.hasher()?;
    hasher.update(&[0; MAX_DIGEST_SIZE][..hash.size()])?;
    hasher.update(&TpmCc::PolicyOr.value().to_be_bytes())?;
    for digest in list.iter() {
        hasher.update(digest)?;
    }
    hasher.finish()
}

pub(super) fn compile_expressions(
    expressions: &[impl AsRef<str>],
    name_alg: TpmAlgId,
    context: &TpmPolicyContext,
) -> Result<TpmCompiledPolicy> {
    let terms = expressions
        .iter()
        .map(|expr| TpmPolicyExpression::parse(expr.as_ref(), context))
        .collect::<Result<Vec<_>, _>>()
        .context("policy")?;
    TpmPolicyExpression::And(terms)
        .compile(name_alg, context)
        .context("policy")
}

pub(super) fn policy_context(
    state: &mut TaskState,
    device: &mut TpmDevice,
) -> Result<TpmPolicyContext> {
    let mut builder = TpmPolicyContext::builder().with_names(fetch_handle_names(state, device)?);
    for (alg, bank) in read_all_pcrs(device)? {
        builder = builder.with_pcr_bank(alg, bank);
    }
    builder.build().context("policy")
}

/// Returns the default symmetric parameters (AES-128-CFB) used to wrap the
/// sensitive area of storage and sealed objects.
#[must_use]
pub fn default_symmetric() -> TpmtSymDefObject {
    TpmtSymDefObject {
        algorithm: TpmAlgId::Aes,
        key_bits: TpmuSymKeyBits::Aes(TpmUint16::from(128)),
        mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
    }
}

/// Returns the TCG H-2 ECC NIST P-256 storage primary template.
///
/// TPMKey hierarchy parents are recreated from this template, which is also
/// used by the kernel trusted-key backend.
#[must_use]
pub fn storage_primary_template() -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::Ecc,
        name_alg: TpmAlgId::Sha256,
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parameters: TpmuPublicParms::Ecc(TpmsEccParms {
            symmetric: default_symmetric(),
            scheme: TpmtEccScheme::default(),
            curve_id: TpmEccCurve::NistP256,
            kdf: TpmtKdfScheme::default(),
        }),
        unique: TpmuPublicId::Ecc(TpmsEccPoint::default()),
    }
}

/// Creates the storage primary of a TPMKey hierarchy parent.
///
/// The handle is tracked, and flushed when the task finishes.
///
/// # Errors
///
/// Returns an error if `TPM2_CreatePrimary` fails or the handle is already
/// tracked.
pub fn create_storage_primary(
    task_state: &mut TaskState,
    device: &mut TpmDevice,
    hierarchy: TpmRh,
) -> Result<TpmHandle> {
    let hierarchy_handle = TpmUint32::new(hierarchy as u32);
    let cmd = TpmCreatePrimaryCommand {
        in_sensitive: Tpm2bSensitiveCreate::default(),
        in_public: Tpm2bPublic {
            inner: storage_primary_template(),
        },
        outside_info: Tpm2bData::default(),
        creation_pcr: TpmlPcrSelection::default(),
        handles: [hierarchy_handle],
    };
    let auth = task_state.auth_for(hierarchy_handle);
    let resp = task_state.execute(device, &cmd, Some(&auth))?;
    let [handle] = resp.unmarshal::<TpmCreatePrimaryResponse>()?.handles;
    task_state.track(device, handle)?;
    Ok(handle)
}

/// Constructs a `TpmtPublic` structure from a template, attributes, and policy.
///
/// Restricted storage parents get AES-128-CFB wrapping. Other objects keep a
/// NULL symmetric definition.
///
/// # Errors
///
/// Returns an error if the template conversion fails.
pub fn resolve_public_template(
    template: &TpmPublicTemplate,
    attributes: TpmaObject,
    auth_policy: Tpm2bDigest,
) -> Result<TpmtPublic> {
    let symmetric = if template.is_storage_parent() {
        default_symmetric()
    } else {
        TpmtSymDefObject::default()
    };

    let template_with_attrs = template
        .clone()
        .with_object_attributes(attributes)
        .with_auth_policy(auth_policy)
        .with_symmetric(symmetric);

    Ok((&template_with_attrs).try_into()?)
}

/// Fetches the mapping of handles in the given class to their names from the
/// device.
///
/// # Errors
///
/// Returns an error if enumeration or reading a live object fails.
pub fn fetch_device_names(
    device: &mut TpmDevice,
    class: TpmHt,
) -> Result<HashMap<TpmHandle, Tpm2bName>> {
    let handles = device.fetch_handles(class).map_err(device_err)?;
    let mut map = HashMap::with_capacity(handles.len());
    for handle in handles {
        let (public, name) = match device.read_public(handle) {
            Ok(object) => object,
            Err(TpmDeviceError::TpmRc(rc))
                if matches!(rc.base(), TpmRcBase::Handle | TpmRcBase::ReferenceH0) =>
            {
                continue;
            }
            Err(err) => {
                return Err(device_err(err))
                    .with_context(|| format!("reading public area of {handle:08x}"));
            }
        };
        if class == TpmHt::Persistent {
            ensure!(
                tpm_make_name(&public)? == name,
                "object Name mismatch: {handle:08x}"
            );
        }
        map.insert(handle, name);
    }

    Ok(map)
}

/// Fetches a map of all available names: persistent handles, and either the
/// virtual handles of the vTPM cache or the physical transient handles.
fn fetch_handle_names(
    state: &mut TaskState,
    device: &mut TpmDevice,
) -> Result<HashMap<TpmHandle, Tpm2bName>> {
    let mut map = fetch_device_names(device, TpmHt::Persistent)?;

    if let Some(cache) = &state.cache {
        for (vhandle, key) in cache.key_iter() {
            let name = tpm_make_name(key.public())?;
            map.insert(vhandle, name);
        }
    } else {
        map.extend(fetch_device_names(device, TpmHt::Transient)?);
    }

    Ok(map)
}
