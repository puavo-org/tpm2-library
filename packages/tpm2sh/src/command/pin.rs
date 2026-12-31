// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::common::{HandleAuth, Password};
use crate::{
    cli::{Task, UsageError},
    error::device_err,
    handle::{NvIndex, PersistentHandle},
    task::TaskContext,
};
use anyhow::{Context, Result, bail, ensure};
use argh::FromArgs;
use tpm2_cli::{PinIndex, PinIndexState};
use tpm2_device::{TpmDevice, TpmHmacAuth, TpmHmacSession, TpmSession};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::TpmUint16,
    data::{Tpm2bAuth, Tpm2bMaxNvBuffer, Tpm2bName, TpmRh, TpmsNvPinCounterParameters},
    frame::{TpmNvDefineSpaceCommand, TpmNvWriteCommand, TpmNvWriteResponse},
};

/// Provision, inspect or unblock a TPM PIN index.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "pin",
    usage = "[--status | --unblock] [--] <parent> <index>",
    note = "For provisioning or --unblock, enter the owner authorization in hex or\n\
            specify --auth-cmd 'owner:hmac=command' before pin. Use owner:hmac:hex\n\
            for hexadecimal output.",
    help_triggers("-h", "--help", "help")
)]
pub struct Pin {
    /// persistent ECC storage parent handle (8 hex digits)
    #[argh(positional)]
    parent: PersistentHandle,

    /// NV index handle (8 hex digits)
    #[argh(positional)]
    index: NvIndex,

    /// show remaining attempts and whether the PIN is blocked
    #[argh(switch)]
    status: bool,

    /// restore three attempts or finish interrupted provisioning without changing the PIN
    #[argh(switch)]
    unblock: bool,
}

pub(crate) struct PreparedPin<'a> {
    options: &'a Pin,
    owner: Option<&'a HandleAuth>,
}

enum CounterWrite {
    Provision(Tpm2bAuth),
    Unblock(Tpm2bName),
}

impl Task for Pin {
    fn validate(&self) -> Result<()> {
        ensure!(
            !(self.status && self.unblock),
            "--status and --unblock are mutually exclusive"
        );
        Ok(())
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        is_tty: bool,
    ) -> Result<()> {
        self.prepare(&[])?.run(context, writer, is_tty)
    }
}

impl Task for PreparedPin<'_> {
    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, _) = context.parts()?;
        let options = self.options;
        let parent = options.parent.into();
        let index = options.index.into();
        let public = PinIndex::storage_parent(device, parent)?;
        let existing = match PinIndex::inspect(device, index)? {
            PinIndexState::Undefined => {
                ensure!(
                    !options.status && !options.unblock,
                    "NV index {index:08x} is not defined"
                );
                None
            }
            PinIndexState::Unwritten(name) => {
                ensure!(
                    options.unblock,
                    "incomplete PIN provisioning for NV index {index:08x}; use pin --unblock"
                );
                Some(name)
            }
            PinIndexState::Written(pin) => {
                ensure!(
                    options.status || options.unblock,
                    "NV index {index:08x} already defined"
                );
                let remaining = pin.remaining(device, parent, &public)?;
                if options.status {
                    let blocked = if remaining == 0 { "yes" } else { "no" };
                    writeln!(writer, "remaining: {remaining}")?;
                    writeln!(writer, "blocked: {blocked}")?;
                    return Ok(());
                }
                Some(pin.name())
            }
        };

        let owner_auth = match self.owner {
            Some(source) => source.read_value().context("reading owner authorization")?,
            None => prompt_owner()?,
        };
        let write = match existing {
            Some(name) => CounterWrite::Unblock(name),
            None => CounterWrite::Provision(prompt_pin()?),
        };
        let mut session =
            TpmHmacSession::open_salted(device, parent, &public).map_err(device_err)?;
        let result = options.write_counter(device, &mut session, &owner_auth, write);
        let flushed = session.flush(device).map_err(device_err);
        if result.is_err()
            && let Err(err) = &flushed
        {
            log::error!("failed to flush PIN session: {err:#}");
        }
        result.and(flushed.context("flushing PIN session"))?;
        let written = PinIndex::read(device, index)?;
        ensure!(
            written.remaining(device, parent, &public)? == PinIndex::LIMIT,
            "PIN counter read-back mismatch"
        );
        Ok(())
    }
}

impl Pin {
    pub(crate) fn prepare<'a>(&'a self, auth: &'a [HandleAuth]) -> Result<PreparedPin<'a>> {
        ensure!(
            !self.status || auth.is_empty(),
            UsageError("pin --status does not accept --auth-cmd")
        );
        let owner = match auth {
            [] => None,
            [entry] if entry.is_owner_hmac() => Some(entry),
            _ => bail!(UsageError(
                "pin accepts one --auth-cmd with owner:hmac or owner:hmac:hex"
            )),
        };
        Ok(PreparedPin {
            options: self,
            owner,
        })
    }

    fn write_counter(
        &self,
        device: &mut TpmDevice,
        session: &mut TpmHmacSession,
        owner_auth: &Tpm2bAuth,
        write: CounterWrite,
    ) -> Result<()> {
        let owner = TpmRh::Owner.value().into();
        let index = self.index.into();
        let name = match write {
            CounterWrite::Unblock(name) => name,
            CounterWrite::Provision(auth) => {
                let define = TpmNvDefineSpaceCommand {
                    handles: [owner],
                    auth,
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
            }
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
    loop {
        let pin = tpm2_cli::prompt_secret("New PIN: ")?;
        if !PinIndex::valid_pin(pin.as_bytes()) {
            eprintln!("PIN must contain 8 to 32 printable ASCII characters");
            continue;
        }
        let confirmed = tpm2_cli::prompt_secret("Confirm new PIN: ")?;
        if pin != confirmed {
            eprintln!("PINs do not match");
            continue;
        }
        return Ok(Tpm2bAuth::try_from(pin.as_bytes())?);
    }
}
