// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::error::device_err;
use anyhow::{Context, Result, bail, ensure};
use tpm2_crypto::{TpmHash, tpm_make_name};
use tpm2_device::{TpmDevice, TpmDeviceError, TpmPolicySession, TpmSession};
use tpm2_protocol::{
    basic::TpmHandle,
    data::{Tpm2bNonce, TpmCc, TpmRcBase, TpmRh},
    frame::{
        TpmAuthCommands, TpmLoadExternalCommand, TpmLoadExternalResponse,
        TpmPolicyAuthorizeCommand, TpmPolicyAuthorizeResponse, TpmPolicyGetDigestCommand,
        TpmPolicyGetDigestResponse, TpmPolicyRestartCommand, TpmPolicyRestartResponse,
        TpmVerifySignatureCommand, TpmVerifySignatureResponse,
    },
};
use tpm2_vtpm::{VtpmPolicyAuthorizeCommand, VtpmPolicyCommand};

type Step = VtpmPolicyCommand;

/// Try paths in file order and return the common policy suffix.
pub(super) fn run_paths<'a>(
    device: &mut TpmDevice,
    session: &TpmPolicySession,
    policy: &'a [Step],
    command: TpmCc,
) -> Result<&'a [Step]> {
    let ends_path = |cmd: &Step| matches!(cmd.cc(), TpmCc::PolicyAuthorize | TpmCc::PolicyOr);
    let Some(last) = policy.iter().rposition(ends_path) else {
        return Ok(policy);
    };
    let (paths, common) = policy.split_at(last + 1);
    for (index, path) in paths.split_inclusive(ends_path).enumerate() {
        if path.iter().any(|step| {
            matches!(step, VtpmPolicyCommand::Parameters(parameters)
                if parameters.cc() == TpmCc::PolicyCommandCode
                    && parameters.body() != command.value().to_be_bytes())
        }) {
            continue;
        }
        if index != 0 {
            let restart = TpmPolicyRestartCommand {
                handles: [session.handle()],
            };
            device
                .transmit(&restart, &[])
                .map_err(device_err)?
                .unmarshal::<TpmPolicyRestartResponse>()?;
        }
        if try_path(device, session, path)? {
            return Ok(common);
        }
    }
    bail!("no policy path matched")
}

fn try_path(device: &mut TpmDevice, session: &TpmPolicySession, path: &[Step]) -> Result<bool> {
    let (last, steps) = path.split_last().context("empty policy path")?;
    for step in steps {
        match session.run(device, [(step.to_command()?, TpmAuthCommands::new())]) {
            Err(TpmDeviceError::TpmRc(rc))
                if matches!(
                    (step.cc(), rc.base()),
                    (TpmCc::PolicyPcr, TpmRcBase::Value)
                        | (TpmCc::PolicyCounterTimer, TpmRcBase::Policy)
                ) =>
            {
                return Ok(false);
            }
            result => result.map_err(device_err)?,
        }
    }
    if let VtpmPolicyCommand::Authorize(auth) = last {
        return authorize(device, session.handle(), auth);
    }
    session
        .run(device, [(last.to_command()?, TpmAuthCommands::new())])
        .map_err(device_err)?;
    Ok(true)
}

fn authorize(
    device: &mut TpmDevice,
    handle: TpmHandle,
    auth: &VtpmPolicyAuthorizeCommand,
) -> Result<bool> {
    let get = TpmPolicyGetDigestCommand { handles: [handle] };
    let approved_policy = device
        .transmit(&get, &[])
        .map_err(device_err)?
        .unmarshal::<TpmPolicyGetDigestResponse>()?
        .policy_digest;
    let hash = TpmHash::try_from(auth.key_sign.name_alg)?;
    let digest = hash.digest_tpm2b(&[approved_policy.as_ref(), auth.policy_ref.as_ref()])?;
    let key_sign = tpm_make_name(&auth.key_sign.inner)?;
    let load = TpmLoadExternalCommand {
        handles: [],
        in_private: None,
        in_public: auth.key_sign.clone(),
        hierarchy: TpmRh::Owner,
    };
    let loaded = device
        .transmit(&load, &[])
        .map_err(device_err)?
        .unmarshal::<TpmLoadExternalResponse>()?;
    let verify = TpmVerifySignatureCommand {
        handles: loaded.handles,
        digest,
        signature: auth.policy_signature.clone(),
    };
    let result = device
        .transmit(&verify, &[])
        .map(tpm2_protocol::frame::TpmResponse::unmarshal::<TpmVerifySignatureResponse>);
    device
        .flush_context(loaded.handles[0])
        .map_err(device_err)?;
    ensure!(loaded.name == key_sign, "incorrect signing key Name");
    let check_ticket = match result {
        Err(TpmDeviceError::TpmRc(rc)) if rc.base() == TpmRcBase::Signature => return Ok(false),
        result => result.map_err(device_err)??.validation,
    };
    let command = TpmPolicyAuthorizeCommand {
        handles: [handle],
        approved_policy,
        policy_ref: Tpm2bNonce::try_from(auth.policy_ref.as_ref())?,
        key_sign,
        check_ticket,
    };
    device
        .transmit(&command, &[])
        .map_err(device_err)?
        .unmarshal::<TpmPolicyAuthorizeResponse>()?;
    Ok(true)
}
