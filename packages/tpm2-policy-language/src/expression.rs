// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    MAX_OR_BRANCHES, TpmPolicyContext, TpmPolicyError, TpmPolicySession, build_and_branch,
};
use std::{collections::hash_map::Entry, fmt};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    basic::{TpmHandle, TpmInt32},
    data::{Tpm2bDigest, Tpm2bName, Tpm2bNonce, TpmAlgId, TpmCc, TpmlDigest, TpmlPcrSelection},
    frame::{
        TpmAuthCommands, TpmCommandValue as TpmCommand, TpmFrame, TpmPolicyAuthValueCommand,
        TpmPolicyCommandCodeCommand, TpmPolicyOrCommand, TpmPolicyPcrCommand,
        TpmPolicyPhysicalPresenceCommand, TpmPolicySecretCommand,
    },
};

/// Compiled TPM policy command stream and resulting policy digest.
/// Each alternative ends in the same `PolicyOR`, followed by the common suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmCompiledPolicy {
    commands: Vec<(TpmCommand, TpmAuthCommands)>,
    digest: Tpm2bDigest,
}

impl TpmCompiledPolicy {
    /// Borrows the compiled commands and their authorization areas.
    ///
    /// For alternatives this contains every branch, not one execution path.
    /// Each branch repeats any PCR prefix and ends in a copy of `PolicyOR`.
    /// Replay one branch through its `PolicyOR`, then the commands after the
    /// last `PolicyOR`. The compiler leaves authorization lists empty.
    #[must_use]
    pub fn commands(&self) -> &[(TpmCommand, TpmAuthCommands)] {
        &self.commands
    }

    /// Returns the resulting policy digest.
    #[must_use]
    pub const fn digest(&self) -> Tpm2bDigest {
        self.digest
    }

    /// Consumes the compiled policy and returns its command stream and digest.
    #[must_use]
    pub fn into_parts(self) -> (Vec<(TpmCommand, TpmAuthCommands)>, Tpm2bDigest) {
        (self.commands, self.digest)
    }
}

/// A parsed TPM policy expression.
#[derive(Debug, Eq, Clone, PartialEq)]
pub enum TpmPolicyExpression {
    /// `authvalue()`: `TPM2_PolicyAuthValue`.
    AuthValue,
    /// `cc(name)`: `TPM2_PolicyCommandCode`.
    CommandCode(TpmCc),
    /// `pcr(selection[:digest])`: `TPM2_PolicyPCR`.
    Pcr {
        /// The PCRs to match.
        selections: TpmlPcrSelection,
        /// The expected digest of the selected PCR values, or `None` to
        /// compute it from the [`TpmPolicyContext`].
        digest: Option<Tpm2bDigest>,
    },
    /// `physicalpresence()`: `TPM2_PolicyPhysicalPresence`.
    PhysicalPresence,
    /// `secret(handle[, copy_ref:hex])`: `TPM2_PolicySecret`.
    Secret {
        /// The entity whose authorization the policy requires.
        auth_handle: TpmHandle,
        /// The `policyRef` that qualifies the authorization, if any.
        copy_ref: Option<Tpm2bDigest>,
    },
    /// Assertions that must all hold, run in order.
    And(Vec<TpmPolicyExpression>),
    /// Two to eight PCR-only alternatives combined with `TPM2_PolicyOR`.
    Or(Vec<TpmPolicyExpression>),
}

impl fmt::Display for TpmPolicyExpression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TpmPolicyExpression::AuthValue => f.write_str("authvalue()"),
            TpmPolicyExpression::CommandCode(code) => {
                f.write_str("cc(")?;
                for ch in crate::command_name(*code) {
                    write!(f, "{ch}")?;
                }
                f.write_str(")")
            }
            TpmPolicyExpression::Pcr { selections, digest } => {
                f.write_str("pcr(")?;
                for (i, bank) in selections.iter().enumerate() {
                    if i != 0 {
                        f.write_str("+")?;
                    }
                    match TpmHash::try_from(bank.hash) {
                        Ok(alg) => write!(f, "{alg}:"),
                        Err(_) => write!(f, "0x{:04x}:", bank.hash.value()),
                    }?;
                    for (j, index) in bank.pcr_select.indices().enumerate() {
                        if j != 0 {
                            f.write_str(",")?;
                        }
                        write!(f, "{index}")?;
                    }
                }
                if let Some(digest) = digest {
                    f.write_str(":")?;
                    for byte in digest.iter() {
                        write!(f, "{byte:02x}")?;
                    }
                }
                f.write_str(")")
            }
            TpmPolicyExpression::PhysicalPresence => f.write_str("physicalpresence()"),
            TpmPolicyExpression::Secret {
                auth_handle,
                copy_ref,
            } => {
                write!(f, "secret({auth_handle:08x}")?;
                if let Some(cr) = copy_ref {
                    f.write_str(", copy_ref:")?;
                    for byte in cr.iter() {
                        write!(f, "{byte:02x}")?;
                    }
                }
                write!(f, ")")
            }
            Self::And(expressions) | Self::Or(expressions) => {
                let separator = if matches!(self, Self::And(_)) {
                    " and "
                } else {
                    " or "
                };
                f.write_str("(")?;
                for (i, expression) in expressions.iter().enumerate() {
                    if i != 0 {
                        f.write_str(separator)?;
                    }
                    write!(f, "{expression}")?;
                }
                f.write_str(")")
            }
        }
    }
}

impl TpmPolicyExpression {
    /// Parses one complete policy expression using the supplied PCR context.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmPolicyError`] for invalid syntax, malformed handles,
    /// invalid PCR selections, trailing tokens, or more than 32 nested
    /// groups.
    pub fn parse(
        input: &str,
        context: &TpmPolicyContext,
    ) -> Result<TpmPolicyExpression, TpmPolicyError> {
        crate::Parser::new(input, context).parse()
    }

    /// Reconstructs an expression from a sequence of TPM policy commands.
    /// Runtime policy session handles are not part of the expression.
    /// For `PolicyOR`, supply all branches in the layout returned by
    /// [`TpmCompiledPolicy::commands`]. This checks the repeated digest lists
    /// for equality, not whether the branch commands produce those digests.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmPolicyError`] if a command or its parameters cannot be
    /// represented in the policy language, or if the sequence is inconsistent.
    pub fn from_commands<'a>(
        command_list: impl IntoIterator<Item = &'a TpmCommand>,
    ) -> Result<TpmPolicyExpression, TpmPolicyError> {
        let mut current_branch = Vec::new();
        let mut branches = Vec::new();
        let mut digests = None;

        for command_body in command_list {
            match command_body {
                TpmCommand::PolicyAuthValue(_) => current_branch.push(Self::AuthValue),
                TpmCommand::PolicyCommandCode(cmd) => {
                    current_branch.push(Self::CommandCode(cmd.code));
                }
                TpmCommand::PolicyPcr(cmd) => current_branch.push(Self::Pcr {
                    selections: cmd.pcrs.clone(),
                    digest: (!cmd.pcr_digest.is_empty()).then_some(cmd.pcr_digest),
                }),
                TpmCommand::PolicyPhysicalPresence(_) => {
                    current_branch.push(Self::PhysicalPresence);
                }
                TpmCommand::PolicySecret(cmd) => {
                    if !cmd.nonce_tpm.is_empty()
                        || !cmd.cp_hash_a.is_empty()
                        || cmd.expiration.value() != 0
                    {
                        return Err(TpmPolicyError::UnsupportedPolicySecretParameters);
                    }
                    current_branch.push(Self::Secret {
                        auth_handle: cmd.handles[0],
                        copy_ref: (!cmd.policy_ref.is_empty()).then_some(cmd.policy_ref),
                    });
                }
                TpmCommand::PolicyOr(cmd) => {
                    let list = digests.get_or_insert(&cmd.p_hash_list);
                    if *list != &cmd.p_hash_list || current_branch.is_empty() {
                        return Err(TpmPolicyError::UnexpectedBranches);
                    }
                    if branches.len() >= list.len() || branches.len() >= MAX_OR_BRANCHES {
                        return Err(TpmPolicyError::MissingBranches);
                    }
                    branches.push(build_and_branch(std::mem::take(&mut current_branch)));
                }
                _ => return Err(TpmPolicyError::InvalidCc(command_body.cc())),
            }
        }

        if let Some(list) = digests {
            if branches.len() != list.len() || !(2..=MAX_OR_BRANCHES).contains(&branches.len()) {
                return Err(TpmPolicyError::MissingBranches);
            }
            let alternatives = Self::Or(branches);
            if current_branch.is_empty() {
                return Ok(alternatives);
            }
            current_branch.insert(0, alternatives);
        }
        Ok(build_and_branch(current_branch))
    }

    /// Returns whether any branch contains a PCR assertion, including one
    /// with an explicit digest.
    #[must_use]
    pub fn has_pcr(&self) -> bool {
        match self {
            Self::Pcr { .. } => true,
            Self::And(terms) | Self::Or(terms) => terms.iter().any(Self::has_pcr),
            Self::AuthValue
            | Self::CommandCode(_)
            | Self::PhysicalPresence
            | Self::Secret { .. } => false,
        }
    }

    /// Looks up missing `PolicySecret` Names in expression order, including
    /// all branches. A lookup can return `None` to leave a handle unresolved.
    /// Each Name added to the context is reused by later references.
    ///
    /// # Errors
    ///
    /// Stops at the first lookup error, retaining Names already resolved.
    pub fn resolve_auth_names<E>(
        &self,
        context: &mut TpmPolicyContext,
        lookup: &mut impl FnMut(TpmHandle) -> Result<Option<Tpm2bName>, E>,
    ) -> Result<(), E> {
        match self {
            Self::And(terms) | Self::Or(terms) => {
                for term in terms {
                    term.resolve_auth_names(context, lookup)?;
                }
            }
            Self::Secret { auth_handle, .. } => {
                if let Entry::Vacant(entry) = context.names.entry(*auth_handle)
                    && let Some(name) = lookup(*auth_handle)?
                {
                    entry.insert(name);
                }
            }
            Self::AuthValue | Self::CommandCode(_) | Self::Pcr { .. } | Self::PhysicalPresence => {}
        }
        Ok(())
    }

    /// Compiles the expression into typed commands and a policy digest.
    ///
    /// Computes the digest in software using `session_hash_alg`. The context
    /// supplies object Names and PCR values. The caller supplies authorization
    /// for `PolicySecret` when executing the commands.
    ///
    /// At most one group of alternatives is supported. Only PCR assertions
    /// may precede the group or occur in its branches. Other assertions can
    /// follow the group. See [`TpmCompiledPolicy::commands`] for replay.
    ///
    /// # Errors
    ///
    /// Returns [`TpmPolicyError::MissingName`] for a missing object Name,
    /// [`TpmPolicyError::InvalidExpression`] for an invalid combination of
    /// alternatives, or [`TpmPolicyError::MissingPcrDigest`] for a missing
    /// PCR value. Propagates command construction and hashing errors.
    pub fn compile(
        &self,
        session_hash_alg: TpmAlgId,
        context: &TpmPolicyContext,
    ) -> Result<TpmCompiledPolicy, TpmPolicyError> {
        let session = TpmPolicySession::new(session_hash_alg)?;
        let mut layout = CommandLayout::default();
        layout.append(self)?;
        let mut compiler = PolicyCompiler {
            session,
            context,
            command_count: layout.len,
            commands: Vec::new(),
        };
        compiler.emit(self)?;
        Ok(TpmCompiledPolicy {
            commands: compiler.commands,
            digest: compiler.session.digest,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct CommandLayout {
    len: usize,
    has_non_pcr: bool,
}

impl CommandLayout {
    fn append(&mut self, expr: &TpmPolicyExpression) -> Result<(), TpmPolicyError> {
        match expr {
            TpmPolicyExpression::And(terms) => {
                for term in terms {
                    self.append(term)?;
                }
            }
            TpmPolicyExpression::Or(branches) => {
                if branches.len() < 2 {
                    return Err(TpmPolicyError::MissingBranches);
                }
                if branches.len() > MAX_OR_BRANCHES {
                    return Err(TpmPolicyError::TooManyBranches);
                }
                if self.has_non_pcr {
                    return Err(TpmPolicyError::InvalidExpression);
                }
                let mut len = 0;
                for branch in branches {
                    let mut path = *self;
                    path.append(branch)?;
                    if path.has_non_pcr || path.len == 0 {
                        return Err(TpmPolicyError::InvalidExpression);
                    }
                    len += path.len + 1;
                }
                self.len = len;
                self.has_non_pcr = true;
            }
            TpmPolicyExpression::Pcr { .. } => self.len += 1,
            TpmPolicyExpression::AuthValue
            | TpmPolicyExpression::CommandCode(_)
            | TpmPolicyExpression::PhysicalPresence
            | TpmPolicyExpression::Secret { .. } => {
                self.len += 1;
                self.has_non_pcr = true;
            }
        }
        Ok(())
    }
}

struct PolicyCompiler<'a> {
    session: TpmPolicySession,
    context: &'a TpmPolicyContext,
    command_count: usize,
    commands: Vec<(TpmCommand, TpmAuthCommands)>,
}

impl PolicyCompiler<'_> {
    fn emit(&mut self, expr: &TpmPolicyExpression) -> Result<(), TpmPolicyError> {
        match expr {
            TpmPolicyExpression::And(terms) => {
                for term in terms {
                    self.emit(term)?;
                }
                Ok(())
            }
            TpmPolicyExpression::Or(branches) => self.emit_or(branches),
            assertion => self.emit_assertion(assertion),
        }
    }

    fn emit_assertion(&mut self, expr: &TpmPolicyExpression) -> Result<(), TpmPolicyError> {
        let command = match expr {
            TpmPolicyExpression::AuthValue => {
                self.session.policy_auth_value()?;
                TpmCommand::PolicyAuthValue(TpmPolicyAuthValueCommand {
                    handles: [0.into()],
                })
            }
            TpmPolicyExpression::CommandCode(code) => {
                self.session.policy_command_code(*code)?;
                TpmCommand::PolicyCommandCode(TpmPolicyCommandCodeCommand {
                    handles: [0.into()],
                    code: *code,
                })
            }
            TpmPolicyExpression::Pcr { selections, digest } => {
                TpmCommand::PolicyPcr(self.pcr(selections, *digest)?)
            }
            TpmPolicyExpression::PhysicalPresence => {
                self.session.policy_physical_presence()?;
                TpmCommand::PolicyPhysicalPresence(TpmPolicyPhysicalPresenceCommand {
                    handles: [0.into()],
                })
            }
            TpmPolicyExpression::Secret {
                auth_handle,
                copy_ref,
            } => TpmCommand::PolicySecret(self.secret(*auth_handle, copy_ref.unwrap_or_default())?),
            _ => return Err(TpmPolicyError::InvalidExpression),
        };
        if self.commands.is_empty() {
            self.commands.reserve_exact(self.command_count);
        }
        self.commands.push((command, TpmAuthCommands::new()));
        Ok(())
    }

    fn pcr(
        &mut self,
        selections: &TpmlPcrSelection,
        digest: Option<Tpm2bDigest>,
    ) -> Result<TpmPolicyPcrCommand, TpmPolicyError> {
        let pcr_digest = if let Some(digest) = digest {
            digest
        } else {
            let mut hasher = self.session.hash_alg.hasher()?;
            for selection in selections.iter() {
                let bank_size = TpmHash::try_from(selection.hash)
                    .map_err(|_| TpmPolicyError::InvalidPcrDigestAlgorithm)?
                    .size();
                let bank_pcrs = self
                    .context
                    .pcrs
                    .get(&selection.hash)
                    .ok_or(TpmPolicyError::MissingPcrDigest)?;

                for index in selection.pcr_select.indices() {
                    let value = bank_pcrs
                        .get(&index)
                        .ok_or(TpmPolicyError::MissingPcrDigest)?;
                    if value.len() != bank_size {
                        return Err(TpmPolicyError::InvalidPcrDigest);
                    }
                    hasher.update(value.as_ref())?;
                }
            }
            hasher.finish()?
        };

        if pcr_digest.as_ref().len() != self.session.hash_alg.size() {
            return Err(TpmPolicyError::InvalidPcrDigest);
        }

        let cmd = TpmPolicyPcrCommand {
            pcr_digest,
            pcrs: selections.clone(),
            handles: [0.into()],
        };

        self.session.policy_pcr(&cmd)?;
        Ok(cmd)
    }

    fn secret(
        &mut self,
        handle: TpmHandle,
        policy_ref: Tpm2bNonce,
    ) -> Result<TpmPolicySecretCommand, TpmPolicyError> {
        let name = self.context.secret_name(handle)?;
        self.session.policy_secret(&name, &policy_ref)?;
        Ok(TpmPolicySecretCommand {
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref,
            expiration: TpmInt32::new(0),
            handles: [handle, 0.into()],
        })
    }

    fn emit_or(&mut self, branches: &[TpmPolicyExpression]) -> Result<(), TpmPolicyError> {
        let prefix_len = self.commands.len();
        let prefix_digest = self.session.digest;
        let mut digests = TpmlDigest::new();
        let mut ends = [0; MAX_OR_BRANCHES];
        for (i, branch) in branches.iter().enumerate() {
            if i != 0 {
                self.commands.extend_from_within(..prefix_len);
                self.session.digest = prefix_digest;
            }
            self.emit(branch)?;
            digests
                .try_push(self.session.digest)
                .map_err(|_| TpmPolicyError::TooManyBranches)?;
            ends[i] = self.commands.len();
            self.commands.push((
                TpmCommand::PolicyOr(TpmPolicyOrCommand::default()),
                TpmAuthCommands::new(),
            ));
        }

        let cmd = TpmPolicyOrCommand {
            p_hash_list: digests,
            handles: [0.into()],
        };
        self.session.policy_or(&cmd)?;
        if let Some((&last, earlier)) = ends[..branches.len()].split_last() {
            for &end in earlier {
                self.commands[end].0 = TpmCommand::PolicyOr(cmd.clone());
            }
            self.commands[last].0 = TpmCommand::PolicyOr(cmd);
        }
        Ok(())
    }
}
