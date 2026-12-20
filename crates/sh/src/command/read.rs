// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::Task,
    command::print_table,
    error::device_err,
    io::{KeyOutput, write_binary},
    pcr::PcrSelection,
    task::{TaskContext, TaskState},
};
use anyhow::{Result, anyhow};
use argh::FromArgs;
use openssl::{
    nid::Nid,
    pkey::{Id as PKeyId, PKey, Public},
    x509::X509,
};
use std::path::PathBuf;
use strum::Display;
use tabled::Tabled;
use tpm2_crypto::{
    TpmEccExternalKey, TpmEllipticCurve, TpmHash, TpmPublicTemplate, TpmRsaExternalKey,
    tpm_make_name,
};
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_policy_language::TpmPolicyExpression;
use tpm2_protocol::{
    basic::{TpmHandle, TpmUint16, TpmUint32},
    data::{TpmAlgId, TpmHt, TpmPt, TpmRcBase, TpmRh, TpmaNv, TpmtPublic},
    frame::{TpmCommandValue as TpmCommand, TpmNvReadCommand, TpmNvReadResponse},
};
use tpm2_vtpm::{VtpmCache, VtpmKey, VtpmPolicyCommand};

#[derive(Debug, Display, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[strum(serialize_all = "kebab-case")]
enum HandleClass {
    Transient,
    Persistent,
    Session,
    NvIndex,
}

#[derive(Tabled)]
struct HandleRow {
    #[tabled(rename = "HANDLE")]
    handle: String,
    #[tabled(rename = "CLASS")]
    class: HandleClass,
    #[tabled(rename = "DETAILS")]
    details: String,
}

/// List handles, inspect objects, or read NV indices or PCRs.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "read", help_triggers("-h", "--help", "help"))]
pub struct Read {
    /// object handle or NV index (eight hexadecimal digits)
    #[argh(positional)]
    pub handle: Option<crate::handle::Handle>,

    /// list physical transient handles instead of cached handles
    #[argh(switch)]
    pub no_cache: bool,

    /// export the RSA or ECC public key (default format: PEM)
    #[argh(switch)]
    public: bool,

    /// use DER with --public (file or redirected stdout)
    #[argh(switch)]
    der: bool,

    /// read PCR values for a baseline, e.g. sha256:0,2,7
    #[argh(option, arg_name = "selection")]
    pcrs: Option<PcrSelection>,

    /// output file for --public or --pcrs (default: standard output)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

impl Task for Read {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.no_cache || self.handle.is_none(),
            "--no-cache is only for listing handles"
        );
        if self.pcrs.is_some() {
            anyhow::ensure!(
                self.handle.is_none() && !self.no_cache && !self.public && !self.der,
                "--pcrs cannot be combined with a handle, --no-cache, --public or --der"
            );
        } else if self.public {
            let handle = self.handle.and_then(|h| h.require_value().ok());
            anyhow::ensure!(
                !self.no_cache
                    && matches!(
                        handle.and_then(TpmHt::from_handle),
                        Some(TpmHt::Transient | TpmHt::Persistent)
                    ),
                "--public requires a transient or persistent object handle without --no-cache"
            );
        } else {
            anyhow::ensure!(!self.der, "--der requires --public");
            anyhow::ensure!(self.output.is_none(), "-O requires --public or --pcrs");
        }
        Ok(())
    }

    fn requires_redirected_stdout(&self) -> bool {
        self.der && self.output.is_none()
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        is_tty: bool,
    ) -> Result<()> {
        let (device, session) = context.parts()?;
        if let Some(selection) = &self.pcrs {
            let values = selection.values(device)?;
            write_binary(writer, self.output.as_deref(), values.encode().as_bytes())
        } else if let Some(handle) = self.handle {
            let handle_val = handle
                .require_value()
                .map_err(|_| anyhow!("handle pattern not allowed: {handle}"))?;
            if TpmHt::from_handle(handle_val) == Some(TpmHt::NvIndex) {
                Self::inspect_nv_index(session, device, writer, handle_val)
            } else {
                self.inspect_object(session, device, writer, handle_val)
            }
        } else {
            Self::list_handles(session, device, writer, is_tty, self.no_cache)
        }
    }
}

impl Read {
    fn hierarchy_name(rh: TpmRh) -> &'static str {
        match rh {
            TpmRh::Owner => "owner",
            TpmRh::Platform => "platform",
            TpmRh::Endorsement => "endorsement",
            TpmRh::Null => "null",
            _ => "unknown",
        }
    }

    fn resolve_hierarchy_str(rh: Option<TpmRh>, handle_val: u32) -> &'static str {
        if let Some(h) = rh {
            Self::hierarchy_name(h)
        } else if handle_val >= 0x8180_0000 {
            "platform"
        } else if handle_val >= 0x8100_0000 {
            "owner"
        } else {
            "unknown"
        }
    }

    fn format_algorithm(public: &TpmtPublic) -> String {
        public_to_template(public).map_or_else(
            |_| format!("{:?}", public.object_type),
            |t| (&t).try_into().unwrap_or_else(|_| "unknown".to_string()),
        )
    }

    fn resolve_parent_str(cache: &VtpmCache<'_>, key: &VtpmKey) -> String {
        if key.parent().object_type == TpmAlgId::Null {
            return Self::hierarchy_name(key.context().hierarchy).to_string();
        }
        match tpm_make_name(key.parent()) {
            Ok(name) => cache
                .handle_by_name(&name)
                .map_or_else(|| "unknown".to_string(), |handle| format!("{handle:08x}")),
            Err(_) => "error".to_string(),
        }
    }

    fn inspect_object(
        &self,
        session: &mut TaskState,
        device: &mut TpmDevice,
        writer: &mut dyn std::io::Write,
        handle_val: u32,
    ) -> Result<()> {
        let handle = TpmHandle::new(handle_val);
        let device_public;
        let cached = session
            .cache
            .as_ref()
            .and_then(|cache| cache.find_by_handle(handle).map(|key| (cache, key)));
        let public = if let Some((_, key)) = cached {
            key.public()
        } else {
            match device.read_public(handle) {
                Ok((public, name)) => {
                    if self.public {
                        anyhow::ensure!(
                            tpm_make_name(&public)? == name,
                            "object Name mismatch: {handle_val:08x}"
                        );
                    }
                    device_public = public;
                    &device_public
                }
                Err(TpmDeviceError::TpmRc(rc))
                    if rc.base() == TpmRcBase::Handle || rc.base() == TpmRcBase::ReferenceH0 =>
                {
                    return Err(anyhow!("unknown handle: {handle_val:08x}"));
                }
                Err(e) => return Err(device_err(e)),
            }
        };
        if self.public {
            let key: PKey<Public> = match public.object_type {
                TpmAlgId::Rsa => PKey::try_from(&TpmRsaExternalKey::try_from(public)?)?,
                TpmAlgId::Ecc => PKey::try_from(&TpmEccExternalKey::try_from(public)?)?,
                _ => anyhow::bail!("expected an RSA or ECC key: {handle_val:08x}"),
            };
            let bytes = if self.der {
                key.public_key_to_der()?
            } else {
                key.public_key_to_pem()?
            };
            return KeyOutput::new(writer, self.output.as_deref()).write(&bytes);
        }

        let alg_str = Self::format_algorithm(public);
        let hierarchy_str =
            Self::resolve_hierarchy_str(cached.map(|(_, key)| key.context().hierarchy), handle_val);
        let parent_str = cached.map_or_else(
            || "unknown".to_string(),
            |(cache, key)| Self::resolve_parent_str(cache, key),
        );
        let policy_str = cached
            .and_then(|(_, key)| Self::format_policy(key.policy()))
            .unwrap_or_else(|| hex::encode(public.auth_policy));

        writeln!(writer, "algorithm: {alg_str}")?;
        writeln!(writer, "hierarchy: {hierarchy_str}")?;
        writeln!(writer, "parent: {parent_str}")?;
        writeln!(
            writer,
            "attributes: {:08x}",
            public.object_attributes.bits()
        )?;
        if !policy_str.is_empty() {
            writeln!(writer, "policy: {policy_str}")?;
        }

        Ok(())
    }

    fn list_handles(
        session: &mut TaskState,
        device: &mut TpmDevice,
        writer: &mut dyn std::io::Write,
        is_tty: bool,
        no_cache: bool,
    ) -> Result<()> {
        let mut rows: Vec<HandleRow> = Vec::new();

        Self::fetch_persistent_rows(device, &mut rows)?;

        if no_cache || session.cache.is_none() {
            Self::fetch_device_transient_rows(device, &mut rows)?;
        } else {
            Self::fetch_cached_transient_rows(session, device, &mut rows)?;
        }

        Self::fetch_session_rows(device, &mut rows)?;
        Self::fetch_saved_session_rows(device, &mut rows)?;
        Self::fetch_nv_rows(session, device, &mut rows)?;

        rows.sort_unstable_by(|a, b| a.handle.cmp(&b.handle));
        print_table(&rows, writer, is_tty)?;

        Ok(())
    }

    fn fetch_persistent_rows(device: &mut TpmDevice, rows: &mut Vec<HandleRow>) -> Result<()> {
        for handle in device
            .fetch_handles(TpmHt::Persistent)
            .map_err(device_err)?
        {
            let handle_val = handle.value();
            let (public, _) = device.read_public(handle).map_err(device_err)?;
            let details: String = (&public_to_template(&public)?).try_into()?;

            let hierarchy = if handle_val >= 0x8180_0000 {
                "platform"
            } else {
                "owner"
            };

            rows.push(HandleRow {
                handle: format!("{handle_val:08x}"),
                class: HandleClass::Persistent,
                details: format!("{hierarchy}:{details}"),
            });
        }
        Ok(())
    }

    fn fetch_device_transient_rows(
        device: &mut TpmDevice,
        rows: &mut Vec<HandleRow>,
    ) -> Result<()> {
        for handle in device.fetch_handles(TpmHt::Transient).map_err(device_err)? {
            let handle_val = handle.value();
            let (public, _) = device.read_public(handle).map_err(device_err)?;
            let details: String = (&public_to_template(&public)?).try_into()?;

            rows.push(HandleRow {
                handle: format!("{handle_val:08x}"),
                class: HandleClass::Transient,
                details,
            });
        }
        Ok(())
    }

    fn fetch_cached_transient_rows(
        session: &mut TaskState,
        device: &mut TpmDevice,
        rows: &mut Vec<HandleRow>,
    ) -> Result<()> {
        session.refresh_cache(device)?;

        let Some(cache) = &session.cache else {
            return Ok(());
        };

        for (vhandle, key) in cache.key_iter() {
            if TpmHt::from_handle(vhandle.value()) == Some(TpmHt::Persistent) {
                continue;
            }

            let parent_str = Self::resolve_parent_str(cache, key);

            let details = public_to_template(key.public()).map_or_else(
                |_| TpmHash::try_from(key.public().object_type).map(|hash| hash.to_string()),
                |t| String::try_from(&t),
            )?;

            rows.push(HandleRow {
                handle: format!("{:08x}", key.handle().value()),
                class: HandleClass::Transient,
                details: format!("{parent_str}:{details}"),
            });
        }
        Ok(())
    }

    fn fetch_session_rows(device: &mut TpmDevice, rows: &mut Vec<HandleRow>) -> Result<()> {
        for handle in device
            .fetch_handles(TpmHt::LOADED_SESSION)
            .map_err(device_err)?
        {
            let handle_val = handle.value();

            let detail = if TpmHt::from_handle(handle_val) == Some(TpmHt::HmacSession) {
                "hmac"
            } else {
                "policy"
            };

            rows.push(HandleRow {
                handle: format!("{handle_val:08x}"),
                class: HandleClass::Session,
                details: detail.to_string(),
            });
        }
        Ok(())
    }

    fn fetch_saved_session_rows(device: &mut TpmDevice, rows: &mut Vec<HandleRow>) -> Result<()> {
        for handle in device
            .fetch_handles(TpmHt::SAVED_SESSION)
            .map_err(device_err)?
        {
            let handle_val = handle.value();
            rows.push(HandleRow {
                handle: format!("{handle_val:08x}"),
                class: HandleClass::Session,
                details: "saved".to_string(),
            });
        }
        Ok(())
    }

    fn fetch_nv_rows(
        session: &mut TaskState,
        device: &mut TpmDevice,
        rows: &mut Vec<HandleRow>,
    ) -> Result<()> {
        for handle in device.fetch_handles(TpmHt::NvIndex).map_err(device_err)? {
            let handle_val = handle.value();
            let details = Self::fetch_nv_details(session, device, handle);
            rows.push(HandleRow {
                handle: format!("{handle_val:08x}"),
                class: HandleClass::NvIndex,
                details,
            });
        }
        Ok(())
    }

    /// Determines the correct handle to use for authorization based on NV
    /// attributes.
    fn resolve_nv_auth(attributes: TpmaNv, handle: u32) -> u32 {
        if attributes.contains(TpmaNv::AUTHREAD) {
            handle
        } else if attributes.contains(TpmaNv::PPREAD) {
            TpmRh::Platform as u32
        } else if attributes.contains(TpmaNv::OWNERREAD) {
            TpmRh::Owner as u32
        } else {
            handle
        }
    }

    pub(super) fn read_nv_index(
        session: &mut TaskState,
        device: &mut TpmDevice,
        handle: u32,
    ) -> Result<Vec<u8>> {
        let max_read_size = device
            .fetch_tpm_property(TpmPt::NvBufferMax)
            .map_err(device_err)?;
        let nv_public = session.read_nv_public(device, handle.into())?;
        let data_size = nv_public.data_size.value() as usize;

        if data_size == 0 {
            return Ok(Vec::new());
        }

        let auth_handle_val = Self::resolve_nv_auth(nv_public.attributes, handle);

        let flags_to_check = TpmaNv::AUTHREAD | TpmaNv::OWNERREAD | TpmaNv::PPREAD;
        let needs_auth = (nv_public.attributes.bits() & flags_to_check.bits()) != 0;

        let auth = needs_auth.then(|| session.auth_for(TpmUint32::new(auth_handle_val)));

        let mut cert_bytes = Vec::with_capacity(data_size);
        let mut offset: usize = 0;

        while offset < data_size {
            let chunk_size = std::cmp::min(max_read_size as usize, data_size - offset);
            let nv_read_cmd = TpmNvReadCommand {
                size: TpmUint16::new(u16::try_from(chunk_size)?),
                offset: TpmUint16::new(u16::try_from(offset)?),
                handles: [auth_handle_val.into(), handle.into()],
            };

            let resp = session.execute(device, &nv_read_cmd, auth.as_ref())?;
            let read_resp = resp.unmarshal::<TpmNvReadResponse>()?;

            let received_len = read_resp.data.len();
            if received_len == 0 {
                break;
            }

            cert_bytes.extend_from_slice(read_resp.data.as_ref());
            offset += received_len;
        }
        Ok(cert_bytes)
    }

    fn inspect_nv_index(
        session: &mut TaskState,
        device: &mut TpmDevice,
        writer: &mut dyn std::io::Write,
        handle: u32,
    ) -> Result<()> {
        let cert_bytes = Self::read_nv_index(session, device, handle)?;

        if cert_bytes.is_empty() {
            log::warn!("{handle:08x}: empty");
            return Ok(());
        }

        if X509::from_der(&cert_bytes).is_ok() {
            let pem_cert = pem::encode(&pem::Pem::new("CERTIFICATE", cert_bytes));
            writeln!(writer, "{pem_cert}")?;
        } else {
            writeln!(writer, "{}", hex::encode(&cert_bytes))?;
        }

        Ok(())
    }

    fn fetch_nv_details(
        session: &mut TaskState,
        device: &mut TpmDevice,
        handle: TpmHandle,
    ) -> String {
        let handle_val = handle.value();

        let Ok(cert_bytes) = Self::read_nv_index(session, device, handle_val) else {
            return String::new();
        };

        if cert_bytes.is_empty() || u32::from(cert_bytes[0]) != 0x30 {
            return String::new();
        }

        Self::fetch_alg_name(&cert_bytes).unwrap_or_default()
    }

    fn fetch_hash_alg(oid_nid: Nid) -> Result<TpmHash> {
        match oid_nid {
            Nid::SHA1WITHRSAENCRYPTION => Ok(TpmHash::Sha1),
            Nid::ECDSA_WITH_SHA256 | Nid::SHA256WITHRSAENCRYPTION => Ok(TpmHash::Sha256),
            Nid::ECDSA_WITH_SHA384 | Nid::SHA384WITHRSAENCRYPTION => Ok(TpmHash::Sha384),
            Nid::ECDSA_WITH_SHA512 | Nid::SHA512WITHRSAENCRYPTION => Ok(TpmHash::Sha512),
            _ => Err(anyhow!("unsupported hash algorithm")),
        }
    }

    fn fetch_alg_name(cert_der: &[u8]) -> Result<String> {
        let cert = X509::from_der(cert_der)
            .map_err(|e| anyhow!("invalid input: DER certificate decode failed: {e}"))?;

        let sig_nid = cert.signature_algorithm().object().nid();
        let sig_alg = Self::fetch_hash_alg(sig_nid)?;
        let sig_alg_str = sig_alg.to_string();

        let pkey = cert
            .public_key()
            .map_err(|_| anyhow!("invalid certificate"))?;
        match pkey.id() {
            PKeyId::RSA => {
                let rsa = pkey.rsa().map_err(|_| anyhow!("invalid RSA parameters"))?;
                let key_bits = u16::try_from(rsa.size() * 8)?;
                Ok(format!("rsa-{key_bits}:{sig_alg_str}"))
            }
            PKeyId::EC => {
                let ec_key = pkey
                    .ec_key()
                    .map_err(|_| anyhow!("invalid ECC parameters"))?;
                let curve_nid = ec_key.group().curve_name();
                let curve = match curve_nid {
                    Some(Nid::X9_62_PRIME256V1) => TpmEllipticCurve::NistP256,
                    Some(Nid::SECP384R1) => TpmEllipticCurve::NistP384,
                    Some(Nid::SECP521R1) => TpmEllipticCurve::NistP521,
                    _ => {
                        return Err(anyhow!("unsupported key algorithm"));
                    }
                };
                Ok(format!("ecc-{curve}:{sig_alg_str}"))
            }
            _ => Err(anyhow!("unsupported key algorithm")),
        }
    }

    fn format_policy(policy: &[VtpmPolicyCommand]) -> Option<String> {
        if policy.is_empty() {
            return None;
        }

        let mut command_list: Vec<TpmCommand> = Vec::with_capacity(policy.len());

        for vtpm_cmd in policy {
            match vtpm_cmd.to_command() {
                Ok(cmd) => command_list.push(cmd),
                Err(_) => return None,
            }
        }

        match TpmPolicyExpression::from_commands(&command_list) {
            Ok(expr) => Some(expr.to_string()),
            Err(_) => None,
        }
    }
}

fn public_to_template(public: &TpmtPublic) -> Result<TpmPublicTemplate> {
    TpmPublicTemplate::try_from(public).map_err(Into::into)
}
