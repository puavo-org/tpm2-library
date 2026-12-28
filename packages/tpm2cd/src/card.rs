// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::key::{Key, Slot};
use std::time::{Duration, Instant};
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_protocol::data::TpmRcBase;
use zeroize::Zeroizing;

const OPENPGP: &[u8] = &[0xd2, 0x76, 0, 1, 0x24, 1];
const HISTORICAL: &[u8] = &[0, 0x73, 0, 0, 0x40, 5, 0x90, 0];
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

    fn with_status(mut data: Zeroizing<Vec<u8>>) -> Self {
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

    fn public_success(data: Vec<u8>) -> Self {
        Self::with_status(Zeroizing::new(data))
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

struct Pin {
    bytes: Zeroizing<Vec<u8>>,
    received: Instant,
}

pub struct Card {
    device: TpmDevice,
    keys: [Option<Key>; 3],
    aid: Vec<u8>,
    application: Vec<u8>,
    discretionary: Vec<u8>,
    selected: bool,
    pins: [Option<Pin>; 2],
    signatures: u32,
}

impl Card {
    pub fn new(keys: [Option<Key>; 3], mut device: TpmDevice) -> anyhow::Result<Self> {
        let mut fingerprints = Vec::new();
        let mut times = Vec::new();
        let mut discretionary = tlv(0xc0, &[0; 10]);
        for (tag, key) in (0xc1..=0xc3).zip(&keys) {
            if let Some(key) = key {
                key.with_loaded(&mut device, |_, _| Ok(()))?;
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
        application.extend(tlv(0x7f66, &[2, 2, 4, 0, 2, 2, 4, 0]));
        Ok(Self {
            device,
            keys,
            aid,
            application,
            discretionary,
            selected: false,
            pins: [None, None],
            signatures: 0,
        })
    }

    pub fn reset(&mut self) {
        self.selected = false;
        self.pins = [None, None];
    }

    pub fn expire(&mut self) {
        for pin in &mut self.pins {
            if pin
                .as_ref()
                .is_some_and(|p| p.received.elapsed() >= Duration::from_secs(30))
            {
                *pin = None;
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
            (0x20, 0x81 | 0x82) => {
                let pin = &mut self.pins[usize::from(*p2 - 0x81)];
                if data.is_empty() {
                    if pin.is_none() {
                        return Err(0x63c1);
                    }
                } else {
                    *pin = None;
                    if !(6..=32).contains(&data.len()) {
                        return Err(0x6700);
                    }
                    // The TPM checks PW1 on the private command, not on VERIFY.
                    *pin = Some(Pin {
                        bytes: Zeroizing::new(data.to_vec()),
                        received: Instant::now(),
                    });
                }
                Ok(ApduResponse::status(SUCCESS))
            }
            (0x2a, 0x9e9a) => self.operate(Slot::Sign, data),
            (0x2a, 0x8086) => self.operate(Slot::Decrypt, data),
            (0x88, 0) => self.operate(Slot::Authenticate, data),
            _ => Err(0x6d00),
        }
    }

    fn operate(&mut self, slot: Slot, data: &[u8]) -> Reply {
        let key = self.keys[slot as usize].as_ref().ok_or(NOT_FOUND)?;
        // PW1 (81) authorizes one signature. scdaemon shares PW1 (82)
        // between decryption and authentication until reset or expiry.
        let cached = &mut self.pins[usize::from(slot != Slot::Sign)];
        let pin = cached.as_ref().ok_or(DENIED)?;
        match Self::remaining_pin_tries(&mut self.device) {
            Ok(1..) => {}
            remaining => {
                *cached = None;
                return Err(remaining.err().unwrap_or(BLOCKED));
            }
        }
        let result = key.execute(&mut self.device, &pin.bytes, data);
        if slot == Slot::Sign || result.is_err() {
            *cached = None;
        }
        let reply = result.map_err(|e| {
            log::error!("TPM operation failed: {e:#}");
            let lockout = e.chain().any(|cause| {
                matches!(
                    cause.downcast_ref(),
                    Some(TpmDeviceError::TpmRc(rc)) if rc.base() == TpmRcBase::Lockout
                )
            });
            if lockout { BLOCKED } else { DENIED }
        })?;
        if slot == Slot::Sign {
            self.signatures = self.signatures.saturating_add(1).min(0xff_ffff);
        }
        Ok(reply)
    }

    fn remaining_pin_tries(device: &mut TpmDevice) -> Result<u8, u16> {
        let remaining = device.remaining_auth_tries().map_err(|e| {
            log::error!("reading TPM PIN retry count: {e}");
            UNKNOWN
        })?;
        Ok(u8::try_from(remaining).unwrap_or(u8::MAX))
    }

    fn pin_status(&mut self) -> Result<Vec<u8>, u16> {
        let remaining = Self::remaining_pin_tries(&mut self.device)?;
        Ok(vec![0, 32, 0, 0, remaining, 0, 0])
    }

    fn get_data(&mut self, tag: u16) -> Reply {
        let bytes = match tag {
            0x4f => return Ok(ApduResponse::success(&self.aid)),
            0x5f52 => return Ok(ApduResponse::success(HISTORICAL)),
            0x65 => [tlv(0x5b, &[]), tlv(0x5f2d, b"en"), tlv(0x5f35, b"9")].concat(),
            0x6e => {
                let status = tlv(0xc4, &self.pin_status()?);
                [
                    &self.application[..],
                    &tlv(0x73, &[&self.discretionary[..], &status].concat()),
                ]
                .concat()
            }
            0x7a => tlv(0x93, &self.signatures.to_be_bytes()[1..]),
            0xc4 => self.pin_status()?,
            0x5e | 0x5f50 => Vec::new(),
            _ => return Err(NOT_FOUND),
        };
        Ok(ApduResponse::public_success(bytes))
    }
}
