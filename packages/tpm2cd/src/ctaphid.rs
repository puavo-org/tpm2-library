// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! CTAPHID framing and discovery for unnumbered 64-byte HID reports.

use std::{
    io,
    time::{Duration, Instant},
};

const BROADCAST: u32 = u32::MAX;
const PING: u8 = 0x81;
const INIT: u8 = 0x86;
const CBOR: u8 = 0x90;
const CANCEL: u8 = 0x91;
const ERROR: u8 = 0xbf;

const INVALID_CMD: u8 = 0x01;
const INVALID_LEN: u8 = 0x03;
const INVALID_SEQ: u8 = 0x04;
const MSG_TIMEOUT: u8 = 0x05;
const CHANNEL_BUSY: u8 = 0x06;
const INVALID_CHANNEL: u8 = 0x0b;

pub type Report = [u8; 64];
const FIRST: usize = size_of::<Report>() - 7;
const NEXT: usize = size_of::<Report>() - 5;
const MAX_PAYLOAD: usize = FIRST + 128 * NEXT;

// CTAP2 success, then canonical CBOR: versions, zero AAGUID and up=false.
// Omitting "up" would imply user presence support.
const INFO: &[u8] = b"\x00\xa3\x01\x81\x68FIDO_2_0\x03\x50\
    \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
    \x04\xa1\x62up\xf4";

pub struct Message {
    channel: u32,
    command: u8,
    data: Vec<u8>,
}

impl Message {
    fn error(channel: u32, code: u8) -> Self {
        Self {
            channel,
            command: ERROR,
            data: vec![code],
        }
    }

    pub fn send(&self, mut write: impl FnMut(&Report) -> io::Result<()>) -> io::Result<()> {
        let mut report = [0; 64];
        report[..4].copy_from_slice(&self.channel.to_be_bytes());
        report[4] = self.command;
        let len = u16::try_from(self.data.len()).expect("bounded CTAPHID message");
        report[5..7].copy_from_slice(&len.to_be_bytes());
        let (first, rest) = self.data.split_at(self.data.len().min(FIRST));
        report[7..7 + first.len()].copy_from_slice(first);
        write(&report)?;
        for (sequence, chunk) in (0u8..).zip(rest.chunks(NEXT)) {
            report[4] = sequence;
            report[5..].fill(0);
            report[5..5 + chunk.len()].copy_from_slice(chunk);
            write(&report)?;
        }
        Ok(())
    }
}

struct Pending {
    response: Message,
    remaining: usize,
    sequence: u8,
    started: Instant,
}

#[derive(Default)]
pub struct Transport {
    last_channel: u32,
    pending: Option<Pending>,
}

impl Transport {
    pub fn expire(&mut self) -> Option<Message> {
        let pending = self
            .pending
            .take_if(|p| p.started.elapsed() >= Duration::from_secs(3))?;
        Some(Message::error(pending.response.channel, MSG_TIMEOUT))
    }

    pub fn receive(&mut self, report: &Report) -> Option<Message> {
        let channel = u32::from_be_bytes(report.first_chunk().copied()?);
        let command = report[4];
        if channel == 0
            || (channel > self.last_channel && !(channel == BROADCAST && command == INIT))
        {
            return Some(Message::error(channel, INVALID_CHANNEL));
        }

        // Only one transaction owns the transport until completion or timeout.
        if let Some(pending) = &self.pending
            && pending.response.channel != channel
        {
            return (command & 0x80 != 0 && command != CANCEL)
                .then(|| Message::error(channel, CHANNEL_BUSY));
        }
        if command == CANCEL {
            return None;
        }
        if command == INIT {
            self.pending = None;
        } else if let Some(mut pending) = self.pending.take() {
            if command != pending.sequence {
                return Some(Message::error(channel, INVALID_SEQ));
            }
            let chunk = &report[5..5 + pending.remaining.min(NEXT)];
            if pending.response.command == PING {
                pending.response.data.extend_from_slice(chunk);
            }
            pending.remaining -= chunk.len();
            if pending.remaining == 0 {
                return Some(pending.response);
            }
            pending.sequence += 1;
            self.pending = Some(pending);
            return None;
        } else if command & 0x80 == 0 {
            return None;
        }

        let length = usize::from(u16::from_be_bytes([report[5], report[6]]));
        if length > MAX_PAYLOAD || (command == INIT && length != 8) {
            return Some(Message::error(channel, INVALID_LEN));
        }
        let first = &report[7..7 + length.min(FIRST)];
        let response = self.start_response(channel, command, first);
        if length <= FIRST {
            return Some(response);
        }
        self.pending = Some(Pending {
            response,
            remaining: length - FIRST,
            sequence: 0,
            started: Instant::now(),
        });
        None
    }

    fn start_response(&mut self, channel: u32, command: u8, first: &[u8]) -> Message {
        const GET_INFO: u8 = 0x04;

        let data = match command {
            INIT => {
                let assigned = if channel == BROADCAST {
                    if self.last_channel == BROADCAST - 1 {
                        return Message::error(BROADCAST, CHANNEL_BUSY);
                    }
                    self.last_channel += 1;
                    self.last_channel
                } else {
                    channel
                };
                // CTAPHID protocol 2, device version 0.0.0, CBOR and no U2F MSG.
                [first, &assigned.to_be_bytes(), &[2, 0, 0, 0, 0x04 | 0x08]].concat()
            }
            PING => first.to_vec(),
            CBOR => match first {
                [] => return Message::error(channel, INVALID_LEN),
                [GET_INFO] => INFO.to_vec(),
                [GET_INFO, ..] => vec![INVALID_LEN],
                _ => vec![INVALID_CMD],
            },
            _ => return Message::error(channel, INVALID_CMD),
        };
        Message {
            channel,
            command,
            data,
        }
    }
}
