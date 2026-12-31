// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    common::policy_context,
    load::{
        Load,
        policy::{KernelPolicy, check_authority, check_limits, signed_digest},
    },
};
use crate::{
    io::{read_key_input, write_object},
    pcr::PCR_COUNT,
    task::TaskState,
};
use anyhow::{Context, Result, bail, ensure};
use openssl::{
    ecdsa::EcdsaSig,
    pkey::{Id, PKey, Private},
    sign::Signer,
};
use std::{cell::OnceCell, collections::HashSet, path::Path, str::FromStr};
use tpm2_crypto::{
    TpmEccExternalKey, TpmExternalKey, TpmHash, TpmPublicTemplate, TpmRsaExternalKey,
};
use tpm2_device::TpmDevice;
use tpm2_policy_language::{TpmCompiledPolicy, TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::{
    TpmWriter,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{
        Tpm2bDigest, Tpm2bName, Tpm2bPublic, TpmAlgId, TpmCc, TpmHt, TpmSt, TpmaNv, TpmaObject,
        TpmsSignatureEcc, TpmsSignatureRsa, TpmtEccScheme, TpmtRsaScheme, TpmtSignature,
        TpmuPublicParms, TpmuSignature,
    },
    frame::{TpmAuthCommands, TpmCommand, TpmCommandValue},
};
use tpm2_tpmkey::{TpmKeyAuthPolicy, TpmKeyFile, TpmKeyPolicyCommand};
use tpm2_vtpm::{VtpmPolicyAuthorizeCommand, VtpmPolicyCommand};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct ObjectPolicy {
    pub digest: Tpm2bDigest,
    pub common: Vec<TpmKeyPolicyCommand>,
    pub paths: Vec<TpmKeyAuthPolicy>,
}

// Check syntax now. Compilation binds PCR selections to the device's bank width.
fn parse_expression(input: &str) -> Result<TpmPolicyExpression> {
    let context =
        TpmPolicyContext::offline(usize::from(tpm2_protocol::constant::TPM_PCR_SELECT_MAX) * 8);
    Ok(TpmPolicyExpression::parse(input, &context)?)
}

#[derive(Debug)]
pub(super) struct PlainPolicy {
    input: Box<str>,
    has_pcr: bool,
    pub(super) requires_password: bool,
}

impl FromStr for PlainPolicy {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let expression = parse_expression(input)?;
        let has_pcr = expression.has_pcr();
        let requires_password = Self::check_auth_value(&expression, true)?;
        Ok(Self {
            input: input.into(),
            has_pcr,
            requires_password,
        })
    }
}

impl PlainPolicy {
    fn check_auth_value(expression: &TpmPolicyExpression, last: bool) -> Result<bool> {
        match expression {
            TpmPolicyExpression::AuthValue => {
                ensure!(last, "place authvalue() last, outside any or group");
                Ok(true)
            }
            TpmPolicyExpression::And(terms) | TpmPolicyExpression::Or(terms) => {
                let common = last && matches!(expression, TpmPolicyExpression::And(_));
                for (index, term) in terms.iter().enumerate() {
                    if Self::check_auth_value(term, common && index + 1 == terms.len())? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn parse(expressions: &[&Self], context: &TpmPolicyContext) -> Result<TpmPolicyExpression> {
        let terms = expressions
            .iter()
            .map(|expr| TpmPolicyExpression::parse(&expr.input, context))
            .collect::<Result<Vec<_>, _>>()
            .context("policy")?;
        Ok(TpmPolicyExpression::And(terms))
    }
}

#[derive(Debug)]
pub(super) enum PolicyArg {
    Plain(PlainPolicy),
    Signed(SignedBranch),
}

impl PolicyArg {
    pub fn requires_password(&self) -> bool {
        matches!(self, Self::Plain(plain) if plain.requires_password)
    }
}

#[derive(Debug)]
pub(super) struct SignedBranch {
    hash: TpmHash,
    path: Box<str>,
    expression: Box<str>,
    authority: OnceCell<Box<Authority>>,
}

impl SignedBranch {
    fn load(&self) -> Result<Authority> {
        Authority::new(&self.path, self.hash).context("invalid --policy")
    }

    fn authority(&self) -> Result<&Authority> {
        if let Some(authority) = self.authority.get() {
            return Ok(authority);
        }
        let authority = Box::new(self.load()?);
        Ok(self.authority.get_or_init(|| authority))
    }
}

impl FromStr for PolicyArg {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let Some((hash, rest)) = input
            .split_once(':')
            .filter(|(head, _)| !head.contains('('))
        else {
            return input.parse().map(Self::Plain);
        };
        let hash = hash.parse::<TpmHash>().context("invalid signer hash")?;
        ensure!(
            matches!(
                hash,
                TpmHash::Sha1 | TpmHash::Sha256 | TpmHash::Sha384 | TpmHash::Sha512
            ),
            "unsupported signer hash"
        );
        // A Windows drive prefix belongs to the key path.
        let start = match rest.as_bytes() {
            [drive, b':', b'\\' | b'/', ..] if cfg!(windows) && drive.is_ascii_alphabetic() => 2,
            _ => 0,
        };
        let separator = rest[start..]
            .find(':')
            .context("expected hash:key:expression")?
            + start;
        let (path, expression) = (&rest[..separator], &rest[separator + 1..]);
        ensure!(!path.is_empty(), "missing signing key");
        check_branch(&parse_expression(expression)?, &mut None)?;
        Ok(Self::Signed(SignedBranch {
            hash,
            path: path.into(),
            expression: expression.into(),
            authority: OnceCell::new(),
        }))
    }
}

fn check_branch(expr: &TpmPolicyExpression, restriction: &mut Option<TpmCc>) -> Result<()> {
    match expr {
        TpmPolicyExpression::Pcr { .. } => (),
        TpmPolicyExpression::CommandCode(code) => {
            ensure!(
                restriction.replace(*code).is_none(),
                "only one cc() per signed branch"
            );
        }
        TpmPolicyExpression::And(terms) => {
            for term in terms {
                check_branch(term, restriction)?;
            }
        }
        _ => bail!("signed policies accept only pcr() and cc() joined by and"),
    }
    Ok(())
}

pub(super) fn validate(args: &[PolicyArg]) -> Result<()> {
    let mut signer = None;
    let mut aliases = HashSet::new();
    let mut plain = false;
    for arg in args {
        match arg {
            PolicyArg::Plain(_) => plain = true,
            PolicyArg::Signed(branch) => {
                ensure!(!plain, "signed --policy arguments must precede plain ones");
                let Some((path, authority)) = signer else {
                    signer = Some((&branch.path, branch.authority()?));
                    continue;
                };
                ensure!(
                    branch.hash == authority.hash,
                    "all signed policies must use the same key and hash"
                );
                if &branch.path != path && aliases.insert(&branch.path) {
                    let other = branch.load()?;
                    ensure!(
                        other.prefix == authority.prefix,
                        "all signed policies must use the same key and hash"
                    );
                }
            }
        }
    }
    Ok(())
}

fn policy_step(
    cmd: &TpmCommandValue,
    auths: &TpmAuthCommands,
    context: &TpmPolicyContext,
    alg: TpmAlgId,
) -> Result<TpmKeyPolicyCommand> {
    let name = if let TpmCommandValue::PolicySecret(secret) = cmd {
        context.secret_name(secret.handles[0])?
    } else {
        Tpm2bName::default()
    };
    let tag = if auths.is_empty() {
        TpmSt::NoSessions
    } else {
        TpmSt::Sessions
    };
    let mut frame = Zeroizing::new([0; TPM_MAX_COMMAND_SIZE]);
    let mut writer = TpmWriter::new(&mut *frame);
    cmd.marshal_frame(tag, auths, &mut writer)?;
    let command = TpmCommand::cast(writer.as_bytes())?;
    let step = VtpmPolicyCommand::from_command(command, &name, alg)?;
    Ok(TpmKeyPolicyCommand::new(step.cc(), step.into_body()?))
}

impl ObjectPolicy {
    pub fn plain<'a>(
        expressions: impl Iterator<Item = Result<&'a PlainPolicy>>,
        state: &TaskState,
        device: &mut TpmDevice,
        alg: TpmAlgId,
    ) -> Result<Self> {
        let expressions = expressions.collect::<Result<Vec<_>>>()?;
        if expressions.is_empty() {
            return Ok(Self::default());
        }
        let mut context = if expressions.iter().any(|expr| expr.has_pcr) {
            policy_context(device)?
        } else {
            TpmPolicyContext::default()
        };
        let expression = PlainPolicy::parse(&expressions, &context)?;
        expression.resolve_auth_names(&mut context, &mut |handle| -> Result<_> {
            if TpmHt::from_handle(handle.value()) != Some(TpmHt::NvIndex) {
                return state.resolve_object_name(device, handle);
            }
            let (public, name) = state
                .verified_nv_public(device, handle)
                .with_context(|| format!("reading NV index {handle:08x}"))?;
            // The first write changes the Name bound into PolicySecret.
            ensure!(
                public.attributes.contains(TpmaNv::WRITTEN),
                "NV index {handle:08x} has not been written"
            );
            Ok(Some(name))
        })?;
        let compiled = expression.compile(alg, &context).context("policy")?;
        Self::from_compiled(&compiled, &context, alg)
    }

    pub(super) fn from_compiled(
        compiled: &TpmCompiledPolicy,
        context: &TpmPolicyContext,
        alg: TpmAlgId,
    ) -> Result<Self> {
        let commands = compiled.commands();
        if let Some(index) = commands
            .iter()
            .position(|(cmd, _)| matches!(cmd, TpmCommandValue::PolicyAuthValue(_)))
        {
            ensure!(
                index + 1 == commands.len(),
                "place authvalue() last, outside any or group"
            );
        }
        let mut steps = Vec::new();
        let mut paths = Vec::new();
        let mut or_command = None;
        for (cmd, auths) in commands {
            if matches!(cmd, TpmCommandValue::PolicyOr(_)) {
                paths.push(TpmKeyAuthPolicy::new(None, std::mem::take(&mut steps)));
                or_command = Some((cmd, auths));
                continue;
            }
            steps.push(policy_step(cmd, auths, context, alg)?);
        }
        if let Some((cmd, auths)) = or_command {
            steps.insert(0, policy_step(cmd, auths, context, alg)?);
        }
        Ok(Self {
            digest: compiled.digest(),
            common: steps,
            paths,
        })
    }

    pub fn compile(
        args: &[PolicyArg],
        state: &TaskState,
        device: &mut TpmDevice,
        alg: TpmAlgId,
    ) -> Result<Self> {
        let signed = args.partition_point(|arg| matches!(arg, PolicyArg::Signed(_)));
        let (branches, suffix) = args.split_at(signed);
        let expressions = suffix.iter().map(|arg| match arg {
            PolicyArg::Plain(expr) => Ok(expr),
            PolicyArg::Signed(_) => bail!("signed --policy arguments must precede plain ones"),
        });
        let Some(PolicyArg::Signed(first)) = branches.first() else {
            return Self::plain(expressions, state, device, alg);
        };
        let mut context = policy_context(device)?;
        let mut common = Vec::new();
        if !suffix.is_empty() {
            let expressions = expressions.collect::<Result<Vec<_>>>()?;
            let expression = PlainPolicy::parse(&expressions, &context)?;
            expression.resolve_auth_names(&mut context, &mut |handle| {
                state.resolve_object_name(device, handle)
            })?;
            let compiled = expression.compile(alg, &context).context("policy")?;
            common.reserve_exact(compiled.commands().len() + 1);
            for (cmd, auths) in compiled.commands() {
                ensure!(
                    matches!(
                        cmd,
                        TpmCommandValue::PolicyPcr(_)
                            | TpmCommandValue::PolicyCommandCode(_)
                            | TpmCommandValue::PolicyAuthValue(_)
                    ),
                    "invalid signed policy suffix"
                );
                common.push(policy_step(cmd, auths, &context, alg)?);
            }
        }
        let authority = first.authority()?;
        let digest = signed_digest(alg, &authority.prefix, &common)?;
        common.insert(0, Authority::command(&authority.prefix)?);
        let mut paths = Vec::new();
        authority.sign_paths(branches, alg, &context, common.len(), &mut paths)?;
        Ok(Self {
            digest,
            common,
            paths,
        })
    }
}

pub(super) fn approve(
    args: &[PolicyArg],
    mut key: TpmKeyFile,
    alg: TpmAlgId,
) -> Result<TpmKeyFile> {
    let Some(PolicyArg::Signed(first)) = args.first() else {
        bail!("--approve requires a signed --policy")
    };
    let public: Tpm2bPublic = Load::unmarshal_exact(key.public())?;
    ensure!(public.name_alg == alg, "object hash mismatch");
    let prefix = check_authority(&key)?.context("expected a signed policy")?;
    let authority = first.authority()?;
    ensure!(authority.prefix == prefix, "signer or policyRef mismatch");
    KernelPolicy::check(&public, &key, Some(&prefix))?;
    let mut paths = key.take_auth_policy().context("missing authPolicy")?;
    let count = key.policy().len() + paths.iter().map(TpmKeyAuthPolicy::len).sum::<usize>();
    let context = TpmPolicyContext::offline(usize::from(PCR_COUNT));
    authority.sign_paths(args, alg, &context, count, &mut paths)?;
    Ok(key.with_auth_policy(paths))
}

#[derive(Debug)]
struct Authority {
    key: PKey<Private>,
    hash: TpmHash,
    prefix: VtpmPolicyAuthorizeCommand,
}

impl Authority {
    fn new(path: &str, hash: TpmHash) -> Result<Self> {
        let pem = read_key_input(Some(Path::new(path)))
            .with_context(|| format!("reading signing key {path}"))?;
        let key = PKey::private_key_from_pem(&pem).context("invalid PEM private key")?;
        let template = TpmPublicTemplate::new()
            .with_name_alg(hash)
            .with_object_attributes(TpmaObject::SIGN_ENCRYPT);
        let mut public = match key.id() {
            Id::RSA => TpmRsaExternalKey::try_from(&key)?.to_public(&template),
            Id::EC => TpmEccExternalKey::try_from(&key)?.to_public(&template),
            _ => bail!("expected an RSA or EC signing key"),
        };
        match &mut public.parameters {
            TpmuPublicParms::Rsa(p) => p.scheme = TpmtRsaScheme::default(),
            TpmuPublicParms::Ecc(p) => p.scheme = TpmtEccScheme::default(),
            _ => bail!("invalid signer public area"),
        }
        let prefix = VtpmPolicyAuthorizeCommand {
            key_sign: Tpm2bPublic { inner: public },
            policy_ref: Tpm2bDigest::default(),
            policy_signature: TpmtSignature {
                sig_alg: TpmAlgId::Null,
                signature: TpmuSignature::Null,
            },
        };
        Ok(Self { key, hash, prefix })
    }

    fn sign_paths(
        &self,
        branches: &[PolicyArg],
        alg: TpmAlgId,
        context: &TpmPolicyContext,
        mut count: usize,
        paths: &mut Vec<TpmKeyAuthPolicy>,
    ) -> Result<()> {
        let mut policies = Vec::with_capacity(branches.len());
        for branch in branches {
            let PolicyArg::Signed(branch) = branch else {
                bail!("expected a signed --policy")
            };
            let compiled =
                TpmPolicyExpression::parse(&branch.expression, context)?.compile(alg, context)?;
            count += compiled.commands().len() + 1;
            check_limits(alg, count)?;
            let mut steps = Vec::with_capacity(compiled.commands().len() + 1);
            for (cmd, auths) in compiled.commands() {
                steps.push(policy_step(cmd, auths, context, alg)?);
            }
            policies.push((compiled.digest(), steps));
        }
        paths.reserve(policies.len());
        let mut approval = self.prefix.clone();
        for (digest, mut steps) in policies {
            approval.policy_signature = self.sign(digest)?;
            steps.push(Self::command(&approval)?);
            paths.push(TpmKeyAuthPolicy::new(None, steps));
        }
        Ok(())
    }

    fn command(auth: &VtpmPolicyAuthorizeCommand) -> Result<TpmKeyPolicyCommand> {
        Ok(TpmKeyPolicyCommand::new(
            TpmCc::PolicyAuthorize,
            write_object(auth)?.to_vec(),
        ))
    }

    fn sign(&self, digest: Tpm2bDigest) -> Result<TpmtSignature> {
        let mut signer = Signer::new(self.hash.into(), &self.key)?;
        signer.update(digest.as_ref())?;
        signer.update(self.prefix.policy_ref.as_ref())?;
        let bytes = signer.sign_to_vec()?;
        let hash = self.hash.into();
        match self.key.id() {
            Id::RSA => Ok(TpmtSignature {
                sig_alg: TpmAlgId::Rsassa,
                signature: TpmuSignature::Rsassa(TpmsSignatureRsa {
                    hash,
                    sig: bytes.as_slice().try_into()?,
                }),
            }),
            Id::EC => {
                let sig = EcdsaSig::from_der(&bytes)?;
                Ok(TpmtSignature {
                    sig_alg: TpmAlgId::Ecdsa,
                    signature: TpmuSignature::Ecdsa(TpmsSignatureEcc {
                        hash,
                        signature_r: sig.r().to_vec().as_slice().try_into()?,
                        signature_s: sig.s().to_vec().as_slice().try_into()?,
                    }),
                })
            }
            _ => bail!("unsupported signing key"),
        }
    }
}
