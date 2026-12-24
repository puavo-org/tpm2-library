// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Compile TPM 2.0 authorization policies on the host.
//!
//! [`TpmPolicyExpression::parse`] reads an expression and
//! [`TpmPolicyExpression::compile`] produces the policy digest for the object's
//! `authPolicy` together with the policy session commands that satisfy it.
//!
//! ```
//! use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
//! use tpm2_protocol::data::TpmAlgId;
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let context = TpmPolicyContext::default();
//!     let expr = TpmPolicyExpression::parse("cc(unseal)", &context)?;
//!     let policy = expr.compile(TpmAlgId::Sha256, &context)?;
//!     let (commands, digest) = policy.into_parts();
//!     assert_eq!((commands.len(), digest.as_ref().len()), (1, 32));
//!     Ok(())
//! }
//! ```
//!
//! Set `authPolicy` to the digest when creating the object. Before the
//! authorized operation, run the commands in a policy session.
//! [`TpmPolicyExpression::from_commands`] reconstructs an expression from a
//! supported command sequence.
//!
//! # Expressions
//!
//! | Expression                | Requirement                                 |
//! | ------------------------- | ------------------------------------------- |
//! | `cc(unseal)`              | Authorize only `TPM2_Unseal`.               |
//! | `pcr(sha256:7,11)`        | Match both PCRs in the SHA-256 bank.        |
//! | `pcr(sha256:7+sha384:11)` | Match one PCR in each of two banks.         |
//! | `secret(81000001)`        | Require the authorization of `81000001`.    |
//! | `authvalue()`             | Prove knowledge of the authorization value. |
//!
//! Command names are lowercase without underscores, as in `cc(pcrread)`. For
//! `secret`, supply the Name of a transient or persistent object with
//! [`TpmPolicyContextBuilder::with_name`]. Hierarchy handles need no Name.
//!
//! `and` joins consecutive assertions. `or` joins two to eight alternatives
//! with `TPM2_PolicyOR`. Put common requirements after the alternatives:
//!
//! ```text
//! (pcr(sha256:7) or pcr(sha256:11)) and cc(unseal)
//! ```
//!
//! Satisfy this policy by running one matching `TPM2_PolicyPCR`, the
//! `TPM2_PolicyOR` and then `TPM2_PolicyCommandCode`. The order of the
//! alternatives determines the `TPM2_PolicyOR` digest. Groups nest up to 32
//! levels deep.
//!
//! # PCR values
//!
//! [`TpmPolicyContextBuilder::with_pcr_bank`] supplies the known PCR values of
//! a bank. Banks may be sparse; the highest configured index determines the
//! selection width. Compiling without an explicit digest requires a value for
//! every selected PCR, or returns [`TpmPolicyError::MissingPcrDigest`].
//! [`TpmPolicyContext::parse_pcr_selection`] converts a selection such as
//! `sha256:0,7+sha384:2` without reading PCRs.
//!
//! For an offline target with 24 PCRs per bank, use
//! [`TpmPolicyContext::offline`] and write `pcr(sha256:7,11:DIGEST)`. `DIGEST`
//! is the hexadecimal hash of the values of PCR 7 and PCR 11 in that order. The
//! bank selects the registers. The session hash passed to `compile` hashes
//! them, so a SHA-384 session takes 96 hexadecimal digits for SHA-256
//! registers.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

mod error;
mod expression;

pub use error::TpmPolicyError;
pub use expression::{TpmCompiledPolicy, TpmPolicyExpression};

use std::{borrow::Cow, collections::HashMap, fmt, iter::Peekable};

use hex::FromHex;

use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::TpmHandle,
    constant::{MAX_DIGEST_SIZE, TPM_PCR_SELECT_MAX},
    data::{
        Tpm2bDigest, Tpm2bName, Tpm2bNonce, TpmAlgId, TpmCc, TpmHt, TpmlPcrSelection,
        TpmsPcrSelect, TpmsPcrSelection,
    },
    frame::{TpmPolicyOrCommand, TpmPolicyPcrCommand},
};

/// Pre-resolved data needed for policy execution.
///
/// This structure must be populated by the caller and passed to
/// [`TpmPolicyExpression::compile()`].
#[derive(Debug, Clone, Default)]
pub struct TpmPolicyContext {
    names: HashMap<TpmHandle, Tpm2bName>,
    pcrs: HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>,
    pcr_count: usize,
}

/// Builder for [`TpmPolicyContext`].
#[derive(Debug, Clone, Default)]
pub struct TpmPolicyContextBuilder {
    names: HashMap<TpmHandle, Tpm2bName>,
    pcrs: HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>,
}

impl TpmPolicyContext {
    /// Parses selections for a target with `pcr_count` PCRs per bank.
    /// No bank values are assumed: each PCR assertion must supply a digest
    /// before compilation.
    #[must_use]
    pub fn offline(pcr_count: usize) -> Self {
        Self {
            pcr_count,
            ..Self::default()
        }
    }

    /// Parses a PCR selection such as `sha256:0,7+sha384:2` in bank order.
    ///
    /// # Errors
    /// Returns an error for invalid syntax, unavailable banks or out-of-range PCRs.
    pub fn parse_pcr_selection(&self, selection: &str) -> Result<TpmlPcrSelection, TpmPolicyError> {
        parse_tpml_pcr_selection_str(selection, self)
    }
    /// Creates a new context builder.
    #[must_use]
    pub fn builder() -> TpmPolicyContextBuilder {
        TpmPolicyContextBuilder::new()
    }

    /// Takes ownership of resolved Names and PCR banks without rebuilding the maps.
    /// The highest configured index determines the selection width for all banks.
    ///
    /// # Errors
    ///
    /// Returns [`TpmPolicyError::PcrIndexTooLarge`] if a configured index exceeds
    /// the maximum supported by the TPM PCR selection bitmap.
    pub fn new(
        names: HashMap<TpmHandle, Tpm2bName>,
        pcrs: HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>,
    ) -> Result<Self, TpmPolicyError> {
        let pcr_count = if let Some(index) = pcrs.values().flat_map(HashMap::keys).copied().max() {
            if index >= u32::from(TPM_PCR_SELECT_MAX) * 8 {
                return Err(TpmPolicyError::PcrIndexTooLarge);
            }
            index as usize + 1
        } else {
            0
        };

        Ok(Self {
            names,
            pcrs,
            pcr_count,
        })
    }

    /// Borrows the Name associated with a handle, if present.
    #[must_use]
    pub fn name(&self, handle: TpmHandle) -> Option<&Tpm2bName> {
        self.names.get(&handle)
    }
}

impl TpmPolicyContextBuilder {
    /// Initializes a new context builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a name for a handle.
    #[must_use]
    pub fn with_name(mut self, handle: impl Into<TpmHandle>, name: Tpm2bName) -> Self {
        self.names.insert(handle.into(), name);
        self
    }

    /// Adds or replaces names for handles.
    #[must_use]
    pub fn with_names<I>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = (TpmHandle, Tpm2bName)>,
    {
        self.names.extend(names);
        self
    }

    /// Adds or replaces the known PCR values for a bank.
    #[must_use]
    pub fn with_pcr_bank<I>(mut self, alg: TpmAlgId, pcrs: I) -> Self
    where
        I: IntoIterator<Item = (u32, Tpm2bDigest)>,
    {
        self.pcrs.insert(alg, pcrs.into_iter().collect());
        self
    }

    /// Builds a policy context.
    ///
    /// # Errors
    ///
    /// Returns [`TpmPolicyError::PcrIndexTooLarge`] if a configured index exceeds
    /// the maximum supported by the TPM PCR selection bitmap.
    pub fn build(self) -> Result<TpmPolicyContext, TpmPolicyError> {
        TpmPolicyContext::new(self.names, self.pcrs)
    }
}

/// Parses a PCR selection string (e.g., "sha1:0,1+sha256:7") into a
/// `TpmlPcrSelection` using context from the `TpmPolicyContext`.
fn parse_tpml_pcr_selection_str(
    selection_str: &str,
    context: &TpmPolicyContext,
) -> Result<TpmlPcrSelection, TpmPolicyError> {
    let mut list = TpmlPcrSelection::new();
    let pcr_select_size = context.pcr_count.div_ceil(8);
    if pcr_select_size > TPM_PCR_SELECT_MAX as usize {
        return Err(TpmPolicyError::PcrSelectionTooLarge);
    }

    for part in selection_str.split('+') {
        let (alg_str, indices_str) = part
            .split_once(':')
            .ok_or(TpmPolicyError::InvalidPcrSelection)?;

        let alg = alg_str
            .trim()
            .parse::<TpmHash>()
            .map_err(|_| TpmPolicyError::InvalidPcrDigestAlgorithm)?;

        if !context.pcrs.is_empty() && !context.pcrs.contains_key(&alg.into()) {
            return Err(TpmPolicyError::MissingPcrBank(alg));
        }

        let mut pcr_select_bytes = [0; TPM_PCR_SELECT_MAX as usize];
        for index in indices_str.split(',') {
            let pcr_index = index
                .trim()
                .parse::<usize>()
                .map_err(|_| TpmPolicyError::InvalidPcrSelection)?;
            if pcr_index >= context.pcr_count {
                return Err(TpmPolicyError::PcrIndexTooLarge);
            }
            pcr_select_bytes[pcr_index / 8] |= 1 << (pcr_index % 8);
        }

        list.try_push(TpmsPcrSelection {
            hash: alg.into(),
            pcr_select: TpmsPcrSelect::try_from(&pcr_select_bytes[..pcr_select_size])
                .map_err(|_| TpmPolicyError::PcrDigestTooLarge)?,
        })
        .map_err(|_| TpmPolicyError::PcrSelectionTooLarge)?;
    }
    Ok(list)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    And,
    Or,
    LParen,
    RParen,
    Comma,
    Ident(&'a str),
}

impl fmt::Display for Token<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Token::And => write!(f, "'and'"),
            Token::Or => write!(f, "'or'"),
            Token::LParen => write!(f, "'('"),
            Token::RParen => write!(f, "')'"),
            Token::Comma => write!(f, "','"),
            Token::Ident(s) => write!(f, "'{s}'"),
        }
    }
}

struct Tokens<'a>(&'a str);

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let input = self.0.trim_start();
        let end = match input.as_bytes().first()? {
            b'(' | b')' | b',' => 1,
            _ => input
                .find(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ','))
                .unwrap_or(input.len()),
        };
        let (word, rest) = input.split_at(end);
        self.0 = rest;
        Some(match word {
            "(" => Token::LParen,
            ")" => Token::RParen,
            "," => Token::Comma,
            "and" => Token::And,
            "or" => Token::Or,
            _ => Token::Ident(word),
        })
    }
}

fn parse_or(
    tokens: &mut Peekable<Tokens<'_>>,
    context: &TpmPolicyContext,
    depth: usize,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    // Only parenthesized groups recurse. Flat chains are iterative.
    if depth > 32 {
        return Err(TpmPolicyError::InvalidExpression);
    }
    let mut expr = parse_and(tokens, context, depth)?;
    while tokens.next_if_eq(&Token::Or).is_some() {
        let rhs = parse_and(tokens, context, depth)?;
        if let TpmPolicyExpression::Or(terms) = &mut expr {
            terms.push(rhs);
        } else {
            expr = TpmPolicyExpression::Or(vec![expr, rhs]);
        }
    }
    Ok(expr)
}

fn parse_and(
    tokens: &mut Peekable<Tokens<'_>>,
    context: &TpmPolicyContext,
    depth: usize,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    let mut expr = parse_primary(tokens, context, depth)?;
    while tokens.next_if_eq(&Token::And).is_some() {
        let rhs = parse_primary(tokens, context, depth)?;
        if let TpmPolicyExpression::And(factors) = &mut expr {
            factors.push(rhs);
        } else {
            expr = TpmPolicyExpression::And(vec![expr, rhs]);
        }
    }
    Ok(expr)
}

fn command_name(code: TpmCc) -> impl Iterator<Item = char> {
    code.as_str()
        .trim_start_matches("TPM_CC_")
        .chars()
        .filter(|&ch| ch != '_')
        .map(|ch| ch.to_ascii_lowercase())
}

fn parse_primary(
    tokens: &mut Peekable<Tokens<'_>>,
    context: &TpmPolicyContext,
    depth: usize,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    let token = tokens.next().ok_or(TpmPolicyError::UnexpectedEnd)?;

    match token {
        Token::LParen => {
            let expr = parse_or(tokens, context, depth + 1)?;
            if tokens.next() != Some(Token::RParen) {
                return Err(TpmPolicyError::ParenthesisMismatch);
            }
            Ok(expr)
        }
        Token::Ident(name) => match name {
            "authvalue" => {
                if tokens.next() != Some(Token::LParen) || tokens.next() != Some(Token::RParen) {
                    return Err(TpmPolicyError::InvalidExpression);
                }
                Ok(TpmPolicyExpression::AuthValue)
            }
            "cc" => {
                if tokens.next() != Some(Token::LParen) {
                    return Err(TpmPolicyError::InvalidExpression);
                }
                let code = match tokens.next() {
                    Some(Token::Ident(name)) => TpmCc::ALL
                        .iter()
                        .copied()
                        .find(|&cc| command_name(cc).eq(name.chars()))
                        .ok_or_else(|| TpmPolicyError::InvalidToken(name.to_owned()))?,
                    Some(token) => return Err(TpmPolicyError::InvalidToken(token.to_string())),
                    None => return Err(TpmPolicyError::UnexpectedEnd),
                };
                if tokens.next() != Some(Token::RParen) {
                    return Err(TpmPolicyError::ParenthesisMismatch);
                }
                Ok(TpmPolicyExpression::CommandCode(code))
            }
            "pcr" => parse_pcr_call(tokens, context),
            "secret" => parse_secret_call(tokens),
            _ => Err(TpmPolicyError::InvalidToken(name.to_owned())),
        },
        _ => Err(TpmPolicyError::InvalidToken(token.to_string())),
    }
}

fn parse_handle(s: &str) -> Result<TpmHandle, TpmPolicyError> {
    let bytes = <[u8; 4]>::from_hex(s).map_err(|_| TpmPolicyError::InvalidToken(s.to_owned()))?;
    TpmHt::try_from(bytes[0]).map_err(|_| TpmPolicyError::InvalidHandleType(bytes[0]))?;
    Ok(TpmHandle::from_be_bytes(bytes))
}

fn parse_digest(value: &str) -> Option<Tpm2bDigest> {
    let mut buf = [0; MAX_DIGEST_SIZE];
    let digest = buf.get_mut(..value.len() / 2)?;
    hex::decode_to_slice(value, digest).ok()?;
    Tpm2bDigest::try_from(&*digest).ok()
}

fn parse_pcr_call(
    tokens: &mut Peekable<Tokens<'_>>,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    match tokens.next() {
        Some(Token::LParen) => {}
        Some(actual_token) => {
            return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
        }
        None => {
            return Err(TpmPolicyError::UnexpectedEnd);
        }
    }

    let mut buf = Cow::Borrowed("");
    loop {
        match tokens.next() {
            Some(Token::RParen) => break,
            Some(Token::Ident(s)) => {
                // Keep whitespace-separated tokens from merging into one value.
                if !buf.is_empty() {
                    buf += " ";
                }
                buf += s;
            }
            Some(Token::Comma) => buf += ",",
            Some(tok @ (Token::And | Token::Or | Token::LParen)) => {
                return Err(TpmPolicyError::InvalidToken(tok.to_string()));
            }
            None => return Err(TpmPolicyError::UnexpectedEnd),
        }
    }

    if let Some((selection_part, digest_part)) = buf.rsplit_once(':')
        && let Ok(selections) = parse_tpml_pcr_selection_str(selection_part, context)
        && let Some(digest) = parse_digest(digest_part.trim())
    {
        return Ok(TpmPolicyExpression::Pcr {
            selections,
            digest: Some(digest),
        });
    }

    let selections = parse_tpml_pcr_selection_str(&buf, context)?;
    Ok(TpmPolicyExpression::Pcr {
        selections,
        digest: None,
    })
}

fn parse_secret_call(
    tokens: &mut Peekable<Tokens<'_>>,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    match tokens.next() {
        Some(Token::LParen) => {}
        Some(actual_token) => {
            return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
        }
        None => {
            return Err(TpmPolicyError::UnexpectedEnd);
        }
    }

    let auth_handle = match tokens.next() {
        Some(Token::Ident(s)) => parse_handle(s)?,
        Some(token) => return Err(TpmPolicyError::InvalidToken(token.to_string())),
        None => return Err(TpmPolicyError::UnexpectedEnd),
    };

    let copy_ref = if tokens.next_if_eq(&Token::Comma).is_some() {
        let ident = match tokens.next() {
            Some(Token::Ident(s)) => s,
            Some(token) => return Err(TpmPolicyError::InvalidToken(token.to_string())),
            None => return Err(TpmPolicyError::UnexpectedEnd),
        };
        let digest = ident
            .strip_prefix("copy_ref:")
            .and_then(parse_digest)
            .ok_or_else(|| TpmPolicyError::InvalidToken(ident.to_owned()))?;
        (!digest.as_ref().is_empty()).then_some(digest)
    } else {
        None
    };

    match tokens.next() {
        Some(Token::RParen) => {}
        Some(actual_token) => {
            return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
        }
        None => {
            return Err(TpmPolicyError::UnexpectedEnd);
        }
    }

    Ok(TpmPolicyExpression::Secret {
        auth_handle,
        copy_ref,
    })
}

const MAX_OR_BRANCHES: usize = 8;

/// A session that simulates TPM policy digest calculations in software.
struct TpmPolicySession {
    digest: Tpm2bDigest,
    hash_alg: TpmHash,
}

impl TpmPolicySession {
    fn new(hash_alg: TpmAlgId) -> Result<Self, TpmPolicyError> {
        let hash_alg = TpmHash::try_from(hash_alg)?;
        let digest = Tpm2bDigest::try_from(&[0; MAX_DIGEST_SIZE][..hash_alg.size()])?;
        Ok(Self { digest, hash_alg })
    }

    fn policy_auth_value(&mut self) -> Result<(), TpmPolicyError> {
        let cc = TpmCc::PolicyAuthValue.value().to_be_bytes();
        self.digest = self.hash_alg.digest_tpm2b(&[self.digest.as_ref(), &cc])?;
        Ok(())
    }

    fn policy_command_code(&mut self, code: TpmCc) -> Result<(), TpmPolicyError> {
        let cc = TpmCc::PolicyCommandCode.value().to_be_bytes();
        let code = code.value().to_be_bytes();
        self.digest = self
            .hash_alg
            .digest_tpm2b(&[self.digest.as_ref(), &cc, &code])?;
        Ok(())
    }

    fn policy_pcr(&mut self, cmd: &TpmPolicyPcrCommand) -> Result<(), TpmPolicyError> {
        let mut bytes = [0; TpmlPcrSelection::SIZE];
        let mut writer = TpmWriter::new(&mut bytes);
        cmd.pcrs.marshal(&mut writer)?;
        let cc = TpmCc::PolicyPcr.value().to_be_bytes();
        self.digest = self.hash_alg.digest_tpm2b(&[
            self.digest.as_ref(),
            &cc,
            writer.as_bytes(),
            cmd.pcr_digest.as_ref(),
        ])?;
        Ok(())
    }

    fn policy_or(&mut self, cmd: &TpmPolicyOrCommand) -> Result<(), TpmPolicyError> {
        // PolicyOR starts from zero and hashes the digests without size prefixes.
        let mut hasher = self.hash_alg.hasher()?;
        hasher.update(&[0; MAX_DIGEST_SIZE][..self.hash_alg.size()])?;
        hasher.update(&TpmCc::PolicyOr.value().to_be_bytes())?;
        for digest in cmd.p_hash_list.iter() {
            hasher.update(digest)?;
        }
        self.digest = hasher.finish()?;
        Ok(())
    }

    fn policy_secret(
        &mut self,
        auth_handle_name: &[u8],
        policy_ref: &Tpm2bNonce,
    ) -> Result<(), TpmPolicyError> {
        let cc = TpmCc::PolicySecret.value().to_be_bytes();
        let first = self
            .hash_alg
            .digest_tpm2b(&[self.digest.as_ref(), &cc, auth_handle_name])?;
        self.digest = self
            .hash_alg
            .digest_tpm2b(&[first.as_ref(), policy_ref.as_ref()])?;
        Ok(())
    }
}

fn build_and_branch(branch: Vec<TpmPolicyExpression>) -> TpmPolicyExpression {
    match <[_; 1]>::try_from(branch) {
        Ok([expr]) => expr,
        Err(terms) => TpmPolicyExpression::And(terms),
    }
}
