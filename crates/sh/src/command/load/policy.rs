// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Local verification of embedded policies for Linux trusted keys.

use anyhow::{Context, Result, bail, ensure};
use tpm2_crypto::{TpmHash, tpm_make_name};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::TpmHandle,
    constant::{MAX_DIGEST_SIZE, TPM_PCR_SELECT_MAX},
    data::{Tpm2bDigest, TpmAlgId, TpmCc, TpmlDigest, TpmtPublic, TpmuSignature},
    frame::{TpmPolicyCounterTimerCommand, TpmUnmarshalBody},
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyPolicyCommand};
use tpm2_vtpm::{MAX_POLICY_COMMANDS, VtpmPolicyAuthorizeCommand};

const MAX_PCR_BANKS: u32 = 16;

pub(in crate::command) fn check_limits(alg: TpmAlgId, count: usize) -> Result<()> {
    ensure!(
        count <= MAX_POLICY_COMMANDS,
        "kernel TPMKey policies are limited to {MAX_POLICY_COMMANDS} commands"
    );
    ensure!(
        matches!(
            alg,
            TpmAlgId::Sha1 | TpmAlgId::Sha256 | TpmAlgId::Sha384 | TpmAlgId::Sha512
        ),
        "unsupported kernel policy name algorithm: {alg:?}"
    );
    Ok(())
}

fn authorize(cmd: &TpmKeyPolicyCommand) -> Result<VtpmPolicyAuthorizeCommand> {
    ensure!(
        cmd.cc() == TpmCc::PolicyAuthorize,
        "expected PolicyAuthorize"
    );
    let (auth, rest) = VtpmPolicyAuthorizeCommand::unmarshal(cmd.body())?;
    ensure!(rest.is_empty(), "trailing PolicyAuthorize data");
    Ok(auth)
}

/// Check the prefix and bind signed paths to a single authority.
pub(in crate::command) fn check_authority(
    key: &TpmKeyFile,
) -> Result<Option<VtpmPolicyAuthorizeCommand>> {
    let assertion =
        |cmd: &TpmKeyPolicyCommand| !matches!(cmd.cc(), TpmCc::PolicyAuthorize | TpmCc::PolicyOr);
    let Some(paths) = key.auth_policy() else {
        ensure!(key.policy().iter().all(assertion), "missing authPolicy");
        return Ok(None);
    };
    ensure!(!paths.is_empty(), "empty authPolicy");
    let (first, common) = key.policy().split_first().context("missing policy")?;
    ensure!(common.iter().all(assertion), "unexpected policy prefix");
    if first.cc() == TpmCc::PolicyOr {
        return Ok(None);
    }
    let signer = authorize(first)?;
    ensure!(
        signer.policy_signature.sig_alg == TpmAlgId::Null,
        "expected unsigned PolicyAuthorize"
    );
    for path in paths {
        let (last, steps) = path.policy().split_last().context("empty signed policy")?;
        ensure!(steps.iter().all(assertion), "nested policy prefix");
        let approval = authorize(last)?;
        ensure!(
            approval.key_sign == signer.key_sign && approval.policy_ref == signer.policy_ref,
            "PolicyAuthorize signer or policyRef mismatch"
        );
        let hash = match approval.policy_signature.signature {
            TpmuSignature::Rsassa(s) | TpmuSignature::Rsapss(s) => s.hash,
            TpmuSignature::Ecdsa(s) => s.hash,
            _ => bail!("unsupported PolicyAuthorize signature"),
        };
        ensure!(
            hash == signer.key_sign.name_alg,
            "signature hash differs from signer Name algorithm"
        );
    }
    Ok(Some(signer))
}

pub(in crate::command) fn signed_digest(
    alg: TpmAlgId,
    signer: &VtpmPolicyAuthorizeCommand,
    common: &[TpmKeyPolicyCommand],
) -> Result<Tpm2bDigest> {
    let mut policy = KernelPolicy::new(alg)?;
    let mut root = policy.authorized_digest(signer)?;
    for command in common {
        root = policy.step(&root, command.cc(), command.body())?;
    }
    Ok(root)
}

/// State shared by all paths through a kernel policy.
pub(in crate::command) struct KernelPolicy {
    hash: TpmHash,
    locality: u8,
    uses_auth: bool,
}

impl KernelPolicy {
    pub(super) fn new(alg: TpmAlgId) -> Result<Self> {
        Ok(Self {
            hash: TpmHash::try_from(alg)?,
            locality: 0,
            uses_auth: false,
        })
    }

    /// Checks the embedded commands and returns whether they require `blobauth`.
    ///
    /// # Errors
    ///
    /// Rejects unsupported commands, malformed branches, and policies whose
    /// computed digest differs from the sealed object's `authPolicy`.
    pub(in crate::command) fn check(
        public: &TpmtPublic,
        key: &TpmKeyFile,
        signer: Option<&VtpmPolicyAuthorizeCommand>,
    ) -> Result<bool> {
        let paths = key.auth_policy().unwrap_or_default();
        let count = key.policy().len()
            + paths
                .iter()
                .map(tpm2_tpmkey::TpmKeyAuthPolicy::len)
                .sum::<usize>();
        check_limits(public.name_alg, count)?;
        let mut policy = Self::new(public.name_alg)?;
        let mut root = Tpm2bDigest::try_from(policy.zero())?;
        let mut commands = key.policy();
        if let Some(signer) = signer {
            for path in paths {
                let mut digest = Tpm2bDigest::try_from(policy.zero())?;
                let (_, steps) = path.policy().split_last().context("empty signed policy")?;
                for cmd in steps {
                    ensure!(
                        matches!(
                            cmd.cc(),
                            TpmCc::PolicyPcr | TpmCc::PolicyCounterTimer | TpmCc::PolicyCommandCode
                        ),
                        "unsupported signed policy step"
                    );
                    digest = policy.step(&digest, cmd.cc(), cmd.body())?;
                }
            }
            root = policy.authorized_digest(signer)?;
            commands = &commands[1..];
        } else if !paths.is_empty() {
            let (prefix, common) = commands.split_first().context("missing PolicyOR")?;
            root = policy.policy_or(prefix.body(), paths)?;
            commands = common;
        }
        for command in commands {
            root = policy.step(&root, command.cc(), command.body())?;
        }
        ensure!(
            root == public.auth_policy,
            "embedded policy does not match the authPolicy of the sealed object"
        );
        Ok(policy.uses_auth)
    }

    fn zero(&self) -> &'static [u8] {
        &[0; MAX_DIGEST_SIZE][..self.hash.size()]
    }

    fn authorized_digest(&self, signer: &VtpmPolicyAuthorizeCommand) -> Result<Tpm2bDigest> {
        let name = tpm_make_name(&signer.key_sign.inner)?;
        let code = TpmCc::PolicyAuthorize.value().to_be_bytes();
        let digest = self
            .hash
            .digest_tpm2b(&[self.zero(), &code, name.as_ref()])?;
        Ok(self
            .hash
            .digest_tpm2b(&[&digest, signer.policy_ref.as_ref()])?)
    }

    pub(super) fn policy_or(
        &mut self,
        body: &[u8],
        paths: &[tpm2_tpmkey::TpmKeyAuthPolicy],
    ) -> Result<Tpm2bDigest> {
        let (list, rest) = TpmlDigest::unmarshal(body).context("malformed PolicyOR")?;
        ensure!(
            rest.is_empty()
                && (2..=8).contains(&list.len())
                && list.iter().all(|d| d.as_ref().len() == self.hash.size()),
            "malformed PolicyOR digest list"
        );
        ensure!(paths.len() == list.len(), "PolicyOR branch count mismatch");
        for (path, expected) in paths.iter().zip(list.iter()) {
            ensure!(!path.is_empty(), "empty PolicyOR branch");
            let mut digest = Tpm2bDigest::try_from(self.zero())?;
            for cmd in path.policy() {
                ensure!(
                    matches!(cmd.cc(), TpmCc::PolicyPcr | TpmCc::PolicyCounterTimer),
                    "unsupported PolicyOR branch assertion"
                );
                digest = self.step(&digest, cmd.cc(), cmd.body())?;
            }
            ensure!(digest == *expected, "PolicyOR branch digest mismatch");
        }
        Ok(crate::command::policy_or_digest(self.hash, &list)?)
    }

    fn step(&mut self, previous: &Tpm2bDigest, cc: TpmCc, body: &[u8]) -> Result<Tpm2bDigest> {
        let malformed = || anyhow::anyhow!("malformed {cc:?} in the embedded policy");
        let code = cc.value().to_be_bytes();
        match cc {
            TpmCc::PolicyPcr => {
                let (selection, digest) = self.pcr(body).ok_or_else(malformed)?;
                Ok(self
                    .hash
                    .digest_tpm2b(&[previous, &code, selection, digest])?)
            }
            TpmCc::PolicyCommandCode => {
                ensure!(body.len() == size_of::<u32>(), malformed());
                Ok(self.hash.digest_tpm2b(&[previous, &code, body])?)
            }
            TpmCc::PolicyLocality => {
                let [locality] = *body else {
                    return Err(malformed());
                };
                self.locality = match (self.locality, locality) {
                    (0, mask) => mask,
                    (a, b) if a < 32 && b < 32 => a & b,
                    (a, b) if a == b => a,
                    _ => bail!("incompatible PolicyLocality values"),
                };
                ensure!(self.locality != 0, "empty PolicyLocality mask");
                Ok(self.hash.digest_tpm2b(&[previous, &code, body])?)
            }
            TpmCc::PolicyCounterTimer => {
                let cmd = TpmPolicyCounterTimerCommand::unmarshal_body(
                    TpmHandle::new(0).as_bytes(),
                    body,
                )
                .with_context(malformed)?;
                let args = self.hash.digest_tpm2b(&[
                    &cmd.operand_b,
                    cmd.offset.as_bytes(),
                    &cmd.operation.value().to_be_bytes(),
                ])?;
                Ok(self.hash.digest_tpm2b(&[previous, &code, &args])?)
            }
            TpmCc::PolicyAuthValue => {
                ensure!(body.is_empty(), malformed());
                self.uses_auth = true;
                Ok(self.hash.digest_tpm2b(&[previous, &code])?)
            }
            _ => bail!("kernel TPMKey policies do not support {cc:?}"),
        }
    }

    /// Returns the selection and digest in policy hash order. Older files
    /// store a sized digest before the selection, as on the TPM wire.
    fn pcr<'a>(&self, body: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        let size = self.hash.size();
        let (prefix, rest) = body.split_first_chunk::<2>()?;
        let (selection, digest) = if usize::from(u16::from_be_bytes(*prefix)) == size {
            let (digest, selection) = rest.split_at_checked(size)?;
            (selection, digest)
        } else {
            body.split_at(body.len().checked_sub(size)?)
        };
        let (count, mut banks) = selection.split_first_chunk::<4>()?;
        let count = u32::from_be_bytes(*count);
        if !(1..=MAX_PCR_BANKS).contains(&count) {
            return None;
        }
        for _ in 0..count {
            let ([_, _, len], rest) = banks.split_first_chunk::<3>()?;
            if *len > TPM_PCR_SELECT_MAX {
                return None;
            }
            banks = rest.get(usize::from(*len)..)?;
        }
        banks.is_empty().then_some((selection, digest))
    }
}
