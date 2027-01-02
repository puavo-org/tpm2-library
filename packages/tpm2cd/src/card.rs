// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    key::{Key, Slot},
    policy::CardPin,
};
use anyhow::Context;
use std::time::{Duration, Instant};
use tpm2_device::{TpmDevice, TpmDeviceError, TpmPolicySession, TpmSession};
use tpm2_protocol::data::{Tpm2bAuth, TpmRcBase};
use zeroize::Zeroizing;

const OPENPGP: &[u8] = &[0xd2, 0x76, 0, 1, 0x24, 1];
const HISTORICAL: &[u8] = &[0, 0x73, 0, 0, 0x40, 5, 0x90, 0];
const EXTENDED_LENGTH_INFO: &[u8] = &[2, 2, 4, 0, 2, 2, 4, 0];
const GET_CHALLENGE_SUPPORTED: u8 = 0x40;
const EXTENDED_CAPABILITIES: &[u8] = &[GET_CHALLENGE_SUPPORTED, 0, 0, u8::MAX, 0, 0, 0, 0, 0, 0];
const NOT_FOUND: u16 = 0x6a88;
const DENIED: u16 = 0x6982;
const BLOCKED: u16 = 0x6983;
const UNKNOWN: u16 = 0x6f00;
const SUCCESS: u16 = 0x9000;

type Reply = Result<ApduResponse, u16>;

pub enum ApduResponse {
    Status([u8; 2]),
    Data(Zeroizing<Vec<u8>>),
}

impl ApduResponse {
    fn status(status: u16) -> Self {
        Self::Status(status.to_be_bytes())
    }

    fn with_status(data: impl Into<Zeroizing<Vec<u8>>>) -> Self {
        let mut data = data.into();
        if data.is_empty() {
            return Self::status(SUCCESS);
        }
        data.extend_from_slice(&SUCCESS.to_be_bytes());
        Self::Data(data)
    }

    pub fn success(data: &[u8]) -> Self {
        if data.is_empty() {
            return Self::status(SUCCESS);
        }
        let mut response =
            Zeroizing::new(Vec::with_capacity(data.len() + SUCCESS.to_be_bytes().len()));
        response.extend_from_slice(data);
        Self::with_status(response)
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Status(status) => status,
            Self::Data(encoded) => encoded,
        }
    }
}

pub fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let [hi, lo] = tag.to_be_bytes();
    let mut result = Vec::with_capacity(value.len() + 5);
    if hi != 0 {
        result.push(hi);
    }
    result.push(lo);
    // Only fixed card objects and validated public key fields are encoded here.
    let [hi, lo] = u16::try_from(value.len())
        .expect("card object length")
        .to_be_bytes();
    match (hi, lo) {
        (0, 0..=127) => result.push(lo),
        (0, _) => result.extend([0x81, lo]),
        _ => result.extend([0x82, hi, lo]),
    }
    result.extend_from_slice(value);
    result
}

// Strip Lc and the optional Le, accepting both short and extended APDUs.
fn payload(bytes: &[u8]) -> Option<&[u8]> {
    let (size, width, body) = match bytes {
        [] | [_] | [0, _, _] => return Some(&[]),
        [0, hi, lo, rest @ ..] => (usize::from(u16::from_be_bytes([*hi, *lo])), 2, rest),
        [n, rest @ ..] => (usize::from(*n), 1, rest),
    };
    if size == 0 || (body.len() != size && body.len() != size + width) {
        return None;
    }
    body.get(..size)
}

struct Verified {
    session: TpmPolicySession,
    received: Instant,
}

impl Verified {
    fn flush(self, device: &mut TpmDevice) -> Result<(), u16> {
        self.session.flush(device).map_err(|error| {
            log::error!("flushing PIN session: {error}");
            UNKNOWN
        })
    }
}

pub struct Card {
    device: TpmDevice,
    keys: [Option<Key>; 3],
    parent_auth: Zeroizing<Tpm2bAuth>,
    aid: Vec<u8>,
    application: Vec<u8>,
    discretionary: Vec<u8>,
    selected: bool,
    pin: CardPin,
    verified: [Option<Verified>; 2],
    signatures: u32,
}

fn is_pin_auth_error(error: &anyhow::Error) -> bool {
    let rc = error.chain().find_map(|cause| match cause.downcast_ref() {
        Some(TpmDeviceError::TpmRc(rc)) => Some(rc.base()),
        _ => None,
    });
    matches!(rc, Some(TpmRcBase::BadAuth | TpmRcBase::AuthUnavailable))
}

impl Drop for Card {
    fn drop(&mut self) {
        self.reset();
    }
}

impl Card {
    pub fn new(
        keys: [Option<Key>; 3],
        mut device: TpmDevice,
        parent_auth: Zeroizing<Tpm2bAuth>,
    ) -> anyhow::Result<Self> {
        let binding = keys
            .iter()
            .flatten()
            .next()
            .context("missing card key")?
            .policy
            .binding;
        let pin = CardPin::open(&mut device, binding)?;
        let mut fingerprints = Vec::new();
        let mut times = Vec::new();
        let mut discretionary = tlv(0xc0, EXTENDED_CAPABILITIES);
        for (tag, key) in (0xc1..=0xc3).zip(&keys) {
            if let Some(key) = key {
                key.with_loaded(&mut device, &pin.parent, &parent_auth, |_, _| Ok(()))?;
                fingerprints.extend(key.fingerprint);
                times.extend(key.created);
                discretionary.extend(tlv(tag, &key.attributes));
            } else {
                fingerprints.extend([0; 20]);
                times.extend([0; 4]);
                discretionary.extend(tlv(tag, &[1, 8, 0, 0, 32, 0]));
            }
        }
        discretionary.extend(tlv(0xc5, &fingerprints));
        discretionary.extend(tlv(0xc6, &[0; 60]));
        discretionary.extend(tlv(0xcd, &times));
        let serial = openssl::sha::sha256(&fingerprints);
        let aid = [OPENPGP, &[3, 4, 0xff, 0], &serial[..4], &[0, 0]].concat();
        let mut application = tlv(0x4f, &aid);
        application.extend(tlv(0x5f52, HISTORICAL));
        application.extend(tlv(0x7f66, EXTENDED_LENGTH_INFO));
        Ok(Self {
            device,
            keys,
            parent_auth,
            aid,
            application,
            discretionary,
            selected: false,
            pin,
            verified: [None, None],
            signatures: 0,
        })
    }

    fn clear(&mut self, index: usize) -> Result<(), u16> {
        self.verified[index]
            .take()
            .map_or(Ok(()), |verified| verified.flush(&mut self.device))
    }

    pub fn reset(&mut self) {
        self.selected = false;
        for index in 0..self.verified.len() {
            let _ = self.clear(index);
        }
    }

    pub fn expire(&mut self) {
        for index in 0..self.verified.len() {
            if self.verified[index]
                .as_ref()
                .is_some_and(|p| p.received.elapsed() >= Duration::from_secs(30))
            {
                let _ = self.clear(index);
            }
        }
    }

    pub fn exchange(&mut self, frame: &[u8]) -> ApduResponse {
        self.expire();
        let reply = self.dispatch(frame).unwrap_or_else(ApduResponse::status);
        if let [_, ins, p1, p2, ..] = frame {
            let status = match &reply {
                ApduResponse::Status(bytes) => u16::from_be_bytes(*bytes),
                ApduResponse::Data(_) => SUCCESS,
            };
            log::debug!("INS {ins:02x} P1P2 {p1:02x}{p2:02x}: {status:04x}");
        }
        reply
    }

    fn dispatch(&mut self, frame: &[u8]) -> Reply {
        let [0, ins, p1, p2, rest @ ..] = frame else {
            return Err(0x6e00);
        };
        let data = payload(rest).ok_or(0x6700u16)?;
        let param = u16::from_be_bytes([*p1, *p2]);
        if *ins == 0xa4 {
            self.reset();
            if *p1 != 4 || !(data == OPENPGP || data == self.aid) {
                return Err(0x6a82);
            }
            self.selected = true;
            return Ok(ApduResponse::status(SUCCESS));
        }
        if !self.selected {
            return Err(0x6999);
        }
        match (*ins, param) {
            (0xca, _) if data.is_empty() => self.get_data(param),
            (0x84, 0) => self.get_challenge(rest),
            (0x84, _) => Err(0x6a86),
            (0x47, 0x8100) => {
                let slot = match data {
                    [0xb6, 0] => Slot::Sign,
                    [0xb8, 0] => Slot::Decrypt,
                    [0xa4, 0] => Slot::Authenticate,
                    _ => return Err(0x6a80),
                };
                let key = self.keys[slot as usize].as_ref().ok_or(NOT_FOUND)?;
                Ok(ApduResponse::success(&key.public))
            }
            (0x20, 0x81 | 0x82) => self.verify(usize::from(*p2 - 0x81), data),
            (0x20, 0xff81 | 0xff82) => {
                if !rest.is_empty() {
                    return Err(0x6700);
                }
                self.clear(usize::from(*p2 - 0x81))?;
                Ok(ApduResponse::status(SUCCESS))
            }
            (0x2a, 0x9e9a) => self.operate(Slot::Sign, data),
            (0x2a, 0x8086) => self.operate(Slot::Decrypt, data),
            (0x88, 0) => self.operate(Slot::Authenticate, data),
            _ => Err(0x6d00),
        }
    }

    fn verify(&mut self, index: usize, data: &[u8]) -> Reply {
        if !data.is_empty() {
            self.clear(index)?;
        }
        let remaining = self.remaining_pin_tries()?;
        if remaining == 0 {
            self.clear(index)?;
            return Err(BLOCKED);
        }
        if data.is_empty() {
            return self.verified[index]
                .as_ref()
                .map(|_| ApduResponse::status(SUCCESS))
                .ok_or(0x63c0 | u16::from(remaining));
        }
        if !tpm2_cli::PinIndex::valid_pin(data) {
            return Err(0x6700);
        }
        let session = match self.pin.verify(&mut self.device, data) {
            Ok(session) => session,
            Err(error) if is_pin_auth_error(&error) => {
                return Err(match self.remaining_pin_tries()? {
                    0 => BLOCKED,
                    n => 0x63c0 | u16::from(n),
                });
            }
            Err(error) => {
                log::error!("authorizing card PIN: {error:#}");
                return Err(UNKNOWN);
            }
        };
        self.verified[index] = Some(Verified {
            session,
            received: Instant::now(),
        });
        Ok(ApduResponse::status(SUCCESS))
    }

    fn operate(&mut self, slot: Slot, data: &[u8]) -> Reply {
        let index = usize::from(slot != Slot::Sign);
        let mut verified = self.verified[index].take().ok_or(DENIED)?;
        let result = self.operate_once(slot, &mut verified.session, data);
        verified.flush(&mut self.device)?;
        let reply = result?;
        if slot == Slot::Sign {
            self.signatures = self.signatures.saturating_add(1).min(0xff_ffff);
        }
        Ok(reply)
    }

    fn operate_once(&mut self, slot: Slot, session: &mut TpmPolicySession, data: &[u8]) -> Reply {
        if self.remaining_pin_tries()? == 0 {
            return Err(BLOCKED);
        }
        let key = self.keys[slot as usize].as_ref().ok_or(NOT_FOUND)?;
        key.execute(
            &mut self.device,
            &self.pin.parent,
            &self.parent_auth,
            session,
            data,
        )
        .map_err(|error| {
            log::error!("TPM operation failed: {error:#}");
            DENIED
        })
    }

    fn remaining_pin_tries(&mut self) -> Result<u8, u16> {
        self.pin.remaining(&mut self.device).map_err(|error| {
            log::error!("reading TPM PIN retry count: {error:#}");
            UNKNOWN
        })
    }

    fn pin_status(&mut self) -> Result<Vec<u8>, u16> {
        let remaining = self.remaining_pin_tries()?;
        Ok(vec![0, 32, 0, 0, remaining, 0, 0])
    }

    fn get_challenge(&mut self, le: &[u8]) -> Reply {
        let length = match le {
            [n] | [0, 0, n] if *n != 0 => usize::from(*n),
            _ => return Err(0x6700),
        };
        let mut challenge =
            Zeroizing::new(Vec::with_capacity(length + SUCCESS.to_be_bytes().len()));
        challenge.resize(length, 0);
        self.device
            .get_random(&mut challenge, None)
            .map_err(|error| {
                log::error!("getting TPM challenge: {error}");
                UNKNOWN
            })?;
        Ok(ApduResponse::with_status(challenge))
    }

    fn key_information(&self) -> [u8; 6] {
        const EMPTY: u8 = 0;
        const IMPORTED: u8 = 2;

        let [sign, decrypt, authenticate] = self
            .keys
            .each_ref()
            .map(|key| if key.is_some() { IMPORTED } else { EMPTY });
        [1, sign, 2, decrypt, 3, authenticate]
    }

    fn get_data(&mut self, tag: u16) -> Reply {
        let bytes = match tag {
            0x4f => return Ok(ApduResponse::success(&self.aid)),
            0x5f52 => return Ok(ApduResponse::success(HISTORICAL)),
            0x7f66 => return Ok(ApduResponse::success(EXTENDED_LENGTH_INFO)),
            0x65 => [tlv(0x5b, &[]), tlv(0x5f2d, b"en"), tlv(0x5f35, b"9")].concat(),
            0x6e => {
                let status = tlv(0xc4, &self.pin_status()?);
                let info = tlv(0xde, &self.key_information());
                [
                    &self.application[..],
                    &tlv(0x73, &[&self.discretionary[..], &info, &status].concat()),
                ]
                .concat()
            }
            0x7a => tlv(0x93, &self.signatures.to_be_bytes()[1..]),
            0xc4 => self.pin_status()?,
            0xde => return Ok(ApduResponse::success(&self.key_information())),
            0x5e | 0x5f50 => Vec::new(),
            _ => return Err(NOT_FOUND),
        };
        Ok(ApduResponse::with_status(bytes))
    }
}
