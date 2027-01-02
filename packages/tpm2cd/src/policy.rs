// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Result, bail, ensure};
use tpm2_cli::PinIndex;
use tpm2_device::{TpmDevice, TpmHmacAuth, TpmHmacSession, TpmPolicySession, TpmSession};
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::{
    basic::TpmHandle,
    data::{Tpm2bAuth, Tpm2bName, TpmAlgId, TpmCc, TpmtPublic},
    frame::{
        TpmPolicyCommandCodeCommand, TpmPolicyCommandCodeResponse,
        TpmPolicyPhysicalPresenceCommand, TpmPolicyPhysicalPresenceResponse,
        TpmPolicySecretCommand, TpmPolicySecretResponse, TpmResponse,
    },
};
use tpm2_tpmkey::TpmKeyFile;
use tpm2_vtpm::VtpmPolicyCommand;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CardBinding {
    parent: TpmHandle,
    index: TpmHandle,
    name: Tpm2bName,
}

pub struct Policy {
    pub binding: CardBinding,
    command: TpmCc,
    requires_presence: bool,
}

impl Policy {
    pub fn check(key: &TpmKeyFile, public: &TpmtPublic, command: TpmCc) -> Result<Self> {
        let policy = key.policy();
        let (secret, restriction, requires_presence) = match policy {
            [secret, restriction] => (secret, restriction, false),
            [secret, presence, restriction] if presence.cc() == TpmCc::PolicyPhysicalPresence => {
                (secret, restriction, true)
            }
            _ => bail!("expected a PIN, optional physical presence and a command restriction"),
        };
        ensure!(
            public.name_alg == TpmAlgId::Sha256
                && key.auth_policy().is_none()
                && secret.cc() == TpmCc::PolicySecret
                && restriction.cc() == TpmCc::PolicyCommandCode
                && restriction.body() == command.value().to_be_bytes(),
            "expected a single PIN policy restricted to {command:?}"
        );
        let VtpmPolicyCommand::Secret(secret) =
            VtpmPolicyCommand::from_parts(secret.cc(), secret.body(), public.name_alg)?
        else {
            bail!("missing PIN policy")
        };
        ensure!(
            secret.policy_ref.is_empty(),
            "unexpected PIN policy reference"
        );
        let index = secret.object_handle_hint;
        let name = secret.object_name;
        // The serialized policy is only a hint. Compare the required digest
        // with the public area that the TPM authenticates at Load.
        let context = TpmPolicyContext::builder().with_name(index, name).build()?;
        let mut terms = Vec::with_capacity(policy.len());
        terms.push(TpmPolicyExpression::Secret {
            auth_handle: index,
            copy_ref: None,
        });
        if requires_presence {
            terms.push(TpmPolicyExpression::PhysicalPresence);
        }
        terms.push(TpmPolicyExpression::CommandCode(command));
        let expected = TpmPolicyExpression::And(terms).compile(public.name_alg, &context)?;
        ensure!(
            public.auth_policy == expected.digest(),
            "PIN policy digest mismatch"
        );
        Ok(Self {
            binding: CardBinding {
                parent: key.parent(),
                index,
                name,
            },
            command,
            requires_presence,
        })
    }

    pub fn restrict(&self, device: &mut TpmDevice, session: &TpmPolicySession) -> Result<()> {
        let handles = [session.handle()];
        if self.requires_presence {
            let presence = TpmPolicyPhysicalPresenceCommand { handles };
            device
                .transmit(&presence, &[])?
                .unmarshal::<TpmPolicyPhysicalPresenceResponse>()?;
        }
        let command = TpmPolicyCommandCodeCommand {
            handles,
            code: self.command,
        };
        device
            .transmit(&command, &[])?
            .unmarshal::<TpmPolicyCommandCodeResponse>()?;
        Ok(())
    }
}

pub struct CardPin {
    binding: CardBinding,
    pub parent: TpmtPublic,
}

impl CardPin {
    pub fn open(device: &mut TpmDevice, binding: CardBinding) -> Result<Self> {
        let parent = PinIndex::storage_parent(device, binding.parent)?;
        let pin = Self { binding, parent };
        pin.remaining(device)?;
        Ok(pin)
    }

    pub fn remaining(&self, device: &mut TpmDevice) -> Result<u8> {
        let index = PinIndex::read(device, self.binding.index)?;
        ensure!(index.name() == self.binding.name, "PIN index Name mismatch");
        index.remaining(device, self.binding.parent, &self.parent)
    }

    // VERIFY retains only a live TPM policy session, never the PIN.
    pub fn verify(&self, device: &mut TpmDevice, pin: &[u8]) -> Result<TpmPolicySession> {
        let value = Zeroizing::new(Tpm2bAuth::try_from(pin)?);
        let policy = TpmPolicySession::open_salted(device, self.binding.parent, &self.parent)?;
        let result = self.authorize(device, &policy, &value);
        if let Err(error) = result {
            policy.flush(device)?;
            return Err(error);
        }
        Ok(policy)
    }

    fn authorize(
        &self,
        device: &mut TpmDevice,
        policy: &TpmPolicySession,
        value: &Tpm2bAuth,
    ) -> Result<()> {
        let mut hmac = TpmHmacSession::open_salted(device, self.binding.parent, &self.parent)?;
        let command = TpmPolicySecretCommand {
            handles: [self.binding.index, policy.handle()],
            nonce_tpm: *policy.nonce_tpm(),
            ..Default::default()
        };
        let auth = TpmHmacAuth {
            auth_value: value,
            names: std::slice::from_ref(&self.binding.name),
        };
        let result = device
            .transmit_authorized_with(&command, &mut hmac, &auth)
            .map(TpmResponse::unmarshal::<TpmPolicySecretResponse>);
        let flush = hmac.flush(device);
        result??;
        flush?;
        Ok(())
    }
}
