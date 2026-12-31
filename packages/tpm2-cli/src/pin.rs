// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Result, ensure};
use tpm2_crypto::tpm_make_name;
use tpm2_device::{TpmDevice, TpmPolicySession, TpmSession};
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::TpmHandle,
    data::{
        Tpm2bName, Tpm2bNvPublic, TpmAlgId, TpmCc, TpmHt, TpmPt, TpmaNv, TpmaObject,
        TpmsNvPinCounterParameters, TpmsNvPublic, TpmtPublic, TpmuPublicParms,
    },
    frame::{
        TpmNvReadCommand, TpmNvReadResponse, TpmPolicyCommandCodeCommand,
        TpmPolicyCommandCodeResponse,
    },
};

/// A written `PIN_FAIL` index with owner-only recovery and public retry status.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PinIndex {
    handle: TpmHandle,
    name: Tpm2bName,
}

/// Provisioning state of a PIN index under a protected owner hierarchy.
pub enum PinIndexState {
    /// The NV handle is available.
    Undefined,
    /// The PIN is set but the retry counter still needs its first write.
    Unwritten(Tpm2bName),
    /// The index has the expected public area after the first write.
    Written(PinIndex),
}

impl PinIndex {
    /// Validates PIN input before provisioning or verification.
    #[must_use]
    pub fn valid_pin(pin: &[u8]) -> bool {
        (8..=32).contains(&pin.len()) && pin.iter().all(|b| (0x20..=0x7e).contains(b))
    }

    /// Reads the storage parent used to salt PIN sessions.
    ///
    /// # Errors
    ///
    /// Rejects an incompatible storage key or a mismatched Name.
    pub fn storage_parent(device: &mut TpmDevice, handle: TpmHandle) -> Result<TpmtPublic> {
        ensure!(
            TpmHt::from_handle(handle.value()) == Some(TpmHt::Persistent),
            "expected a persistent parent"
        );
        let (parent, name) = device.read_public(handle)?;
        ensure!(
            tpm_make_name(&parent)? == name,
            "storage parent {handle:08x} Name does not match its public area"
        );
        for (attribute, label) in [
            (TpmaObject::FIXED_TPM, "fixedTPM"),
            (TpmaObject::FIXED_PARENT, "fixedParent"),
            (TpmaObject::SENSITIVE_DATA_ORIGIN, "sensitiveDataOrigin"),
            (TpmaObject::RESTRICTED, "restricted"),
            (TpmaObject::DECRYPT, "decrypt"),
            (TpmaObject::USER_WITH_AUTH, "userWithAuth"),
        ] {
            ensure!(
                parent.object_attributes.contains(attribute),
                "storage parent {handle:08x} is missing the {label} attribute"
            );
        }
        ensure!(
            parent.name_alg == TpmAlgId::Sha256,
            "storage parent {handle:08x} must use SHA-256 as its Name algorithm"
        );
        let (TpmuPublicParms::Ecc(ecc), TpmuPublicParms::Ecc(expected)) = (
            parent.parameters,
            crate::storage_primary_template().parameters,
        ) else {
            anyhow::bail!("storage parent {handle:08x} must be a P-256 ECC key");
        };
        ensure!(
            ecc.curve_id == expected.curve_id,
            "storage parent {handle:08x} must use the P-256 curve"
        );
        ensure!(
            ecc.symmetric == expected.symmetric,
            "storage parent {handle:08x} must use AES-128-CFB"
        );
        ensure!(
            ecc.scheme == expected.scheme,
            "storage parent {handle:08x} must have a null ECC scheme"
        );
        ensure!(
            ecc.kdf == expected.kdf,
            "storage parent {handle:08x} must have a null KDF"
        );
        Ok(parent)
    }

    /// The required retry limit for all slots on the card.
    pub const LIMIT: u8 = 3;

    /// Checks the hierarchy that can reset or replace the index.
    ///
    /// # Errors
    ///
    /// Fails if `ownerAuthSet` is clear or the property cannot be read.
    pub fn check_owner(device: &mut TpmDevice) -> Result<()> {
        const OWNER_AUTH_SET: u32 = 1;
        ensure!(
            device.fetch_tpm_property(TpmPt::Permanent)? & OWNER_AUTH_SET != 0,
            "PIN recovery requires a protected TPM owner hierarchy"
        );
        Ok(())
    }

    /// Constructs the unwritten NV public area for provisioning.
    ///
    /// # Errors
    ///
    /// Fails for a non-NV handle or if the read policy cannot be compiled.
    pub fn template(handle: TpmHandle) -> Result<Tpm2bNvPublic> {
        ensure!(
            TpmHt::from_handle(handle.value()) == Some(TpmHt::NvIndex),
            "expected an NV index"
        );
        // PIN_FAIL requires NO_DA: the index, not the global DA counter,
        // tracks failures. The public policy permits only reading the count.
        let policy = TpmPolicyExpression::CommandCode(TpmCc::NvRead)
            .compile(TpmAlgId::Sha256, &TpmPolicyContext::offline(0))?;
        Ok(Tpm2bNvPublic {
            inner: TpmsNvPublic {
                nv_index: handle,
                name_alg: TpmAlgId::Sha256,
                attributes: TpmaNv::PIN_FAIL
                    | TpmaNv::NO_DA
                    | TpmaNv::OWNERWRITE
                    | TpmaNv::AUTHREAD
                    | TpmaNv::POLICYREAD,
                auth_policy: policy.digest(),
                data_size: 8u16.into(),
            },
        })
    }

    /// Checks the live NV public area against both provisioning states.
    ///
    /// # Errors
    ///
    /// Rejects an unprotected owner hierarchy or an incompatible index.
    pub fn inspect(device: &mut TpmDevice, handle: TpmHandle) -> Result<PinIndexState> {
        Self::check_owner(device)?;
        let mut expected = Self::template(handle)?.inner;
        let (public, name) = match device.read_nv_public(handle) {
            Ok(index) => index,
            Err(err) if err.is_missing_handle() => return Ok(PinIndexState::Undefined),
            Err(err) => return Err(err.into()),
        };
        if public == expected {
            return Ok(PinIndexState::Unwritten(name));
        }
        expected.attributes |= TpmaNv::WRITTEN;
        ensure!(
            public == expected,
            "incompatible TPM PIN index {handle:08x}"
        );
        Ok(PinIndexState::Written(Self { handle, name }))
    }

    /// Validates the live index, including its Name after the first write.
    ///
    /// # Errors
    ///
    /// Rejects unprotected, uninitialized or incompatible indices.
    pub fn read(device: &mut TpmDevice, handle: TpmHandle) -> Result<Self> {
        match Self::inspect(device, handle)? {
            PinIndexState::Written(pin) => Ok(pin),
            PinIndexState::Unwritten(_) => {
                anyhow::bail!("incomplete PIN provisioning for NV index {handle:08x}")
            }
            PinIndexState::Undefined => anyhow::bail!("NV index {handle:08x} is not defined"),
        }
    }

    /// Returns the Name used by `PolicySecret`.
    #[must_use]
    pub const fn name(&self) -> Tpm2bName {
        self.name
    }

    /// Reads the counter without authenticating the PIN or resetting failures.
    ///
    /// # Errors
    ///
    /// Fails on a TPM error or a malformed or incompatible retry limit.
    pub fn remaining(
        &self,
        device: &mut TpmDevice,
        parent: TpmHandle,
        public: &TpmtPublic,
    ) -> Result<u8> {
        let mut session = TpmPolicySession::open_salted(device, parent, public)?;
        let result = self.read_counter(device, &mut session);
        let flush = session.flush(device);
        let remaining = result?;
        flush?;
        Ok(remaining)
    }

    fn read_counter(&self, device: &mut TpmDevice, session: &mut TpmPolicySession) -> Result<u8> {
        let policy = TpmPolicyCommandCodeCommand {
            handles: [session.handle()],
            code: TpmCc::NvRead,
        };
        device
            .transmit(&policy, &[])?
            .unmarshal::<TpmPolicyCommandCodeResponse>()?;
        let command = TpmNvReadCommand {
            handles: [self.handle, self.handle],
            size: 8u16.into(),
            offset: 0u16.into(),
        };
        let names = [self.name, self.name];
        let response = device
            .transmit_authorized_with(&command, session, &names.as_slice())?
            .unmarshal::<TpmNvReadResponse>()?;
        let (counter, rest) = TpmsNvPinCounterParameters::unmarshal(&response.data)?;
        ensure!(
            rest.is_empty() && counter.pin_limit.value() == u32::from(Self::LIMIT),
            "invalid TPM PIN retry limit"
        );
        Self::LIMIT
            .checked_sub(u8::try_from(counter.pin_count.value())?)
            .ok_or_else(|| anyhow::anyhow!("invalid TPM PIN retry count"))
    }
}
