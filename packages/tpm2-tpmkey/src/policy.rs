// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    TpmKeyError,
    asn1::{Octets, TpmKeyCommandAsn1},
};
use tpm2_protocol::data::TpmCc;

/// A command code and its `TPMKey` policy body, without a TPM frame header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmKeyPolicyCommand {
    cc: TpmCc,
    body: Vec<u8>,
}

impl TpmKeyPolicyCommand {
    /// Takes ownership of the encoded body for command `cc`.
    #[must_use]
    pub const fn new(cc: TpmCc, body: Vec<u8>) -> Self {
        TpmKeyPolicyCommand { cc, body }
    }

    /// Returns the TPM command code.
    #[must_use]
    pub const fn cc(&self) -> TpmCc {
        self.cc
    }

    /// Borrows the encoded policy body.
    #[must_use]
    pub const fn body(&self) -> &[u8] {
        self.body.as_slice()
    }

    pub(crate) fn validate(&self) -> Result<(), TpmKeyError> {
        if matches!(
            self.cc,
            TpmCc::PolicyAuthValue
                | TpmCc::PolicyGetDigest
                | TpmCc::PolicyPassword
                | TpmCc::PolicyPhysicalPresence
        ) {
            return if self.body.is_empty() {
                Ok(())
            } else {
                Err(TpmKeyError::UnexpectedPolicyBody(self.cc))
            };
        }
        if matches!(
            self.cc,
            TpmCc::PolicyNv
                | TpmCc::PolicySecret
                | TpmCc::PolicySigned
                | TpmCc::PolicyAuthorize
                | TpmCc::PolicyCommandCode
                | TpmCc::PolicyCounterTimer
                | TpmCc::PolicyCpHash
                | TpmCc::PolicyLocality
                | TpmCc::PolicyNameHash
                | TpmCc::PolicyOr
                | TpmCc::PolicyTicket
                | TpmCc::PolicyPcr
                | TpmCc::PolicyDuplicationSelect
                | TpmCc::PolicyNvWritten
                | TpmCc::PolicyTemplate
                | TpmCc::PolicyAuthorizeNv
                | TpmCc::PolicyAcSendSelect
                | TpmCc::PolicyCapability
                | TpmCc::PolicyParameters
                | TpmCc::PolicyTransportSpdm
        ) {
            Ok(())
        } else {
            Err(TpmKeyError::InvalidCc(self.cc.value()))
        }
    }
}

/// An optional name and a sequence of `TPMKey` authorization policy commands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TpmKeyAuthPolicy {
    name: Option<String>,
    policy: Vec<TpmKeyPolicyCommand>,
}

impl TpmKeyAuthPolicy {
    /// Takes ownership of the name and policy commands.
    #[must_use]
    pub const fn new(name: Option<String>, policy: Vec<TpmKeyPolicyCommand>) -> Self {
        TpmKeyAuthPolicy { name, policy }
    }

    /// Borrows the optional policy name.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Borrows the policy commands in file order.
    #[must_use]
    pub const fn policy(&self) -> &[TpmKeyPolicyCommand] {
        self.policy.as_slice()
    }

    /// Returns the number of commands in the policy.
    #[must_use]
    pub fn len(&self) -> usize {
        self.policy.len()
    }

    /// Returns `true` if the policy contains no commands.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.policy.is_empty()
    }
}

impl TryFrom<TpmKeyCommandAsn1<Octets<Vec<u8>>>> for TpmKeyPolicyCommand {
    type Error = TpmKeyError;

    fn try_from(val: TpmKeyCommandAsn1<Octets<Vec<u8>>>) -> Result<Self, Self::Error> {
        let cc = TpmCc::try_from(val.command_code)
            .map_err(|_| TpmKeyError::InvalidCc(val.command_code))?;
        let command = Self {
            cc,
            body: val.command_policy.0,
        };
        command.validate()?;
        Ok(command)
    }
}

impl<'a> From<&'a TpmKeyPolicyCommand> for TpmKeyCommandAsn1<Octets<&'a [u8]>> {
    fn from(c: &'a TpmKeyPolicyCommand) -> Self {
        Self {
            command_code: c.cc.value(),
            command_policy: Octets(c.body()),
        }
    }
}
