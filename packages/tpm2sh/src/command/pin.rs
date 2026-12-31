// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::common::Password;
use crate::{
    cli::Task,
    error::device_err,
    handle::{NvIndex, PersistentHandle},
    task::TaskContext,
};
use anyhow::{Context, Result, ensure};
use argh::FromArgs;
use tpm2_cli::PinIndex;
use tpm2_device::{TpmDevice, TpmHmacAuth, TpmHmacSession, TpmSession};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::TpmUint16,
    data::{Tpm2bAuth, Tpm2bMaxNvBuffer, TpmRh, TpmsNvPinCounterParameters},
    frame::{TpmNvDefineSpaceCommand, TpmNvWriteCommand, TpmNvWriteResponse},
};

/// Provision or unblock a TPM PIN index.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "pin", help_triggers("-h", "--help", "help"))]
pub struct Pin {
    /// persistent ECC storage parent handle (8 hex digits)
    #[argh(positional)]
    parent: PersistentHandle,

    /// NV index handle (8 hex digits)
    #[argh(positional)]
    index: NvIndex,

    /// reset the failure counter to 0 of 3 without changing the PIN
    #[argh(switch)]
    unblock: bool,
}

impl Task for Pin {
    fn run(
        &self,
        context: &mut TaskContext,
        _writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, _) = context.parts()?;
        PinIndex::check_owner(device)?;
        let parent = self.parent.into();
        let public = PinIndex::storage_parent(device, parent)?;
        let existing = if self.unblock {
            let pin = PinIndex::read(device, self.index.into())?;
            pin.remaining(device, parent, &public)?;
            Some(pin)
        } else {
            None
        };

        let owner_auth = prompt_owner()?;
        let mut session =
            TpmHmacSession::open_salted(device, parent, &public).map_err(device_err)?;
        let result = self.write_counter(device, &mut session, &owner_auth, existing);
        let flushed = session.flush(device).map_err(device_err);
        if result.is_err()
            && let Err(err) = &flushed
        {
            log::error!("failed to flush PIN session: {err:#}");
        }
        result.and(flushed.context("flushing PIN session"))?;
        let written = PinIndex::read(device, self.index.into())?;
        ensure!(
            written.remaining(device, parent, &public)? == PinIndex::LIMIT,
            "PIN counter read-back mismatch"
        );
        Ok(())
    }
}

impl Pin {
    fn write_counter(
        &self,
        device: &mut TpmDevice,
        session: &mut TpmHmacSession,
        owner_auth: &Tpm2bAuth,
        existing: Option<PinIndex>,
    ) -> Result<()> {
        let owner = TpmRh::Owner.value().into();
        let index = self.index.into();
        let name = if let Some(pin) = existing {
            pin.name()
        } else {
            let define = TpmNvDefineSpaceCommand {
                handles: [owner],
                auth: prompt_pin()?,
                public_info: PinIndex::template(index)?,
            };
            session
                .define_pin(device, &define, owner_auth)
                .map_err(device_err)?;

            // The first write sets WRITTEN and changes the NV Name.
            let (public, name) = device.read_nv_public(index).map_err(device_err)?;
            ensure!(
                public == define.public_info.inner,
                "unexpected public area for new PIN index {index:08x}"
            );
            name
        };

        let counter = TpmsNvPinCounterParameters {
            pin_count: 0u32.into(),
            pin_limit: u32::from(PinIndex::LIMIT).into(),
        };
        let mut bytes = [0; TpmsNvPinCounterParameters::SIZE];
        counter.marshal(&mut TpmWriter::new(&mut bytes))?;
        let write = TpmNvWriteCommand {
            handles: [owner, index],
            data: Tpm2bMaxNvBuffer::try_from(bytes.as_slice())?,
            offset: TpmUint16::new(0),
        };
        let auth = TpmHmacAuth {
            auth_value: owner_auth,
            names: &[name],
        };
        device
            .transmit_authorized_with(&write, session, &auth)
            .map_err(device_err)?
            .unmarshal::<TpmNvWriteResponse>()?;

        Ok(())
    }
}

fn prompt_owner() -> Result<Tpm2bAuth> {
    let value = tpm2_cli::prompt_secret("Owner authorization (hex): ")?
        .parse::<Password>()
        .context("invalid owner authorization")?;
    ensure!(
        value.iter().any(|&byte| byte != 0),
        "owner authorization must be nonzero"
    );
    Ok(Tpm2bAuth::try_from(&*value)?)
}

fn prompt_pin() -> Result<Tpm2bAuth> {
    let pin = tpm2_cli::prompt_secret("New PIN: ")?;
    ensure!(
        PinIndex::valid_pin(pin.as_bytes()),
        "PIN must contain 8 to 32 printable ASCII characters"
    );
    let confirmed = tpm2_cli::prompt_secret("Confirm new PIN: ")?;
    ensure!(pin == confirmed, "PINs do not match");
    Ok(Tpm2bAuth::try_from(pin.as_bytes())?)
}
