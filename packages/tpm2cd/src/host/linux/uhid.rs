// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Linux UHID transport for the FIDO usage page.

use crate::ctaphid::{Report, Transport};
use anyhow::{Context, Result, bail};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
};
use std::{
    fs::File,
    io::{self, Read, Write},
};
use tpm2_cli::TEARDOWN;
use uhid_virt::{Bus, CreateParams, InputEvent, OutputEvent, StreamError, UHID_EVENT_SIZE};

// FIDO Alliance usage page, U2F authenticator application, unnumbered reports.
const DESCRIPTOR: &[u8] = &[
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

pub fn open() -> Result<File> {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/uhid")
        .context("opening /dev/uhid")
}

fn write_event(mut file: &File, event: InputEvent<'_>) -> io::Result<()> {
    let bytes: [u8; UHID_EVENT_SIZE] = event.into();
    file.write_all(&bytes)
}

pub fn serve(mut file: &File) -> Result<()> {
    // libfido2 enumerates USB HID devices. Do not claim a hardware vendor ID.
    let params = CreateParams {
        name: "tpm2cd FIDO2".into(),
        phys: String::new(),
        uniq: String::new(),
        bus: Bus::USB,
        vendor: 0,
        product: 0,
        version: 0,
        country: 0,
        rd_data: DESCRIPTOR.to_vec(),
    };
    write_event(file, InputEvent::Create(params)).context("creating FIDO2 device")?;
    let mut transport = Transport::default();
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    let send = move |data: &Report| write_event(file, InputEvent::Input { data });
    while !TEARDOWN.requested() {
        let mut fds = [PollFd::new(file, PollFlags::IN)];
        let ready = match poll(&mut fds, Some(&timeout)) {
            Ok(count) => count,
            Err(Errno::INTR) => continue,
            Err(err) => return Err(err.into()),
        };
        if let Some(reply) = transport.expire() {
            reply.send(send)?;
        }
        if ready == 0 {
            continue;
        }
        // UHID delivers one event per read. Short events are zero-extended.
        let mut bytes = [0; UHID_EVENT_SIZE];
        if file.read(&mut bytes)? == 0 {
            bail!("unexpected end of /dev/uhid");
        }
        match OutputEvent::try_from(bytes) {
            Ok(OutputEvent::Output { data }) => {
                // hidraw writes can include the zero report ID.
                let payload = match data.as_slice() {
                    [0, rest @ ..] if rest.len() == size_of::<Report>() => rest,
                    other => other,
                };
                if let Ok(report) = payload.try_into()
                    && let Some(reply) = transport.receive(report)
                {
                    reply.send(send)?;
                }
            }
            Ok(OutputEvent::GetReport { id, .. }) => {
                write_event(
                    file,
                    InputEvent::GetReportReply {
                        id,
                        err: 1,
                        data: Vec::new(),
                    },
                )?;
            }
            Ok(OutputEvent::SetReport { id, .. }) => {
                write_event(file, InputEvent::SetReportReply { id, err: 1 })?;
            }
            Ok(OutputEvent::Stop) => bail!("FIDO2 device stopped"),
            Ok(OutputEvent::Start { .. } | OutputEvent::Open | OutputEvent::Close) => (),
            Err(StreamError::Io(err)) => return Err(err.into()),
            Err(StreamError::UnknownEventType(kind)) => bail!("unknown UHID event {kind}"),
        }
    }
    write_event(file, InputEvent::Destroy).context("destroying FIDO2 device")
}
