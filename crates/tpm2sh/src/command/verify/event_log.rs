// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    io::read_public_file,
    pcr::{PCR_COUNT, PcrValues},
};
use anyhow::{Context, Result, ensure};
use std::{io::Read, path::Path};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{basic::TpmList, constant::MAX_DIGEST_SIZE, data::TpmAlgId};

const MAX_ALGORITHMS: usize = 8;

struct Log<'a>(&'a [u8]);

impl<'a> Log<'a> {
    const SPEC_ID: &'static [u8; 16] = b"Spec ID Event03\0";
    const NO_ACTION: u32 = 3;
    const SEPARATOR: u32 = 4;
    const ACTION: u32 = 5;
    const S_CRTM_VERSION: u32 = 8;
    const EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
    const EFI_GPT: u32 = 0x8000_0006;
    const EFI_ACTION: u32 = 0x8000_0007;
    const HCRTM: u32 = 0x8000_0010;

    fn field<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.0.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn word(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.field()?))
    }

    fn hash(&mut self) -> Result<TpmHash> {
        let id = TpmAlgId::try_from(u16::from_le_bytes(self.field()?))?;
        Ok(id.try_into()?)
    }

    fn data(&mut self) -> Result<&'a [u8]> {
        let size = usize::try_from(self.word()?)?;
        self.0.split_off(..size).context("truncated event data")
    }

    fn header(&mut self) -> Result<TpmList<TpmHash, MAX_ALGORITHMS>> {
        ensure!(
            self.word()? == 0 && self.word()? == Self::NO_ACTION && self.field::<20>()? == [0; 20],
            "invalid Spec ID event"
        );
        let mut spec = Log(self.data()?);
        ensure!(
            &spec.field::<16>()? == Self::SPEC_ID && spec.word()? == 0,
            "expected a PC Client Spec ID Event03 log"
        );
        let [_, major, _, uintn] = spec.field()?;
        ensure!(
            major == 2 && matches!(uintn, 1 | 2),
            "invalid Spec ID version or integer size"
        );
        let count = usize::try_from(spec.word()?)?;
        ensure!(
            (1..=MAX_ALGORITHMS).contains(&count),
            "invalid Spec ID algorithm count"
        );
        let mut hashes = TpmList::new();
        for _ in 0..count {
            let hash = spec.hash()?;
            let size = u16::from_le_bytes(spec.field()?);
            ensure!(
                usize::from(size) == hash.size(),
                "invalid {hash} digest size"
            );
            ensure!(!hashes.contains(&hash), "duplicate Spec ID algorithm");
            hashes.try_push(hash)?;
        }
        let [vendor_size] = spec.field()?;
        ensure!(
            spec.0.len() == usize::from(vendor_size),
            "invalid Spec ID vendor data length"
        );
        Ok(hashes)
    }

    fn event(&mut self, hashes: &[TpmHash]) -> Result<Event<'a>> {
        let index = self.word()?;
        ensure!(index < u32::from(PCR_COUNT), "invalid PCR index {index}");
        let kind = self.word()?;
        let count = usize::try_from(self.word()?)?;
        ensure!(
            (1..=hashes.len()).contains(&count),
            "invalid event digest count"
        );
        let mut digests = TpmList::new();
        for _ in 0..count {
            let hash = self.hash()?;
            ensure!(hashes.contains(&hash), "undeclared event algorithm {hash}");
            ensure!(
                !digests.iter().any(|(alg, _)| *alg == hash),
                "duplicate event algorithm {hash}"
            );
            let digest = self
                .0
                .split_off(..hash.size())
                .context("truncated event digest")?;
            ensure!(
                kind != Self::NO_ACTION || digest.iter().all(|&b| b == 0),
                "nonzero EV_NO_ACTION digest"
            );
            digests.try_push((hash, digest))?;
        }
        Ok(Event {
            index,
            kind,
            digests,
            data: self.data()?,
        })
    }
}

struct Event<'a> {
    index: u32,
    kind: u32,
    digests: TpmList<(TpmHash, &'a [u8]), MAX_ALGORITHMS>,
    data: &'a [u8],
}

struct Register<'a> {
    index: u32,
    hash: TpmHash,
    value: [u8; MAX_DIGEST_SIZE],
    expected: &'a [u8],
}

enum PcrZero {
    Reset,
    LocalitySet,
    Extended,
}

pub(super) struct Replay<'a> {
    registers: Vec<Register<'a>>,
    zero: PcrZero,
}

impl<'a> Replay<'a> {
    pub fn verify(path: &Path, baseline: &'a PcrValues) -> Result<()> {
        let bytes = read_public_file(path, 16 * 1024 * 1024)?;
        let mut log = Log(&bytes);
        let hashes = log.header()?;
        let mut registers = Vec::with_capacity(baseline.iter().len());
        for pcr in baseline.iter() {
            ensure!(
                hashes.contains(&pcr.hash),
                "event log lacks the {} bank",
                pcr.hash
            );
            ensure!(pcr.index < 16, "EFI replay supports only PCRs 0 through 15");
            registers.push(Register {
                index: pcr.index,
                hash: pcr.hash,
                value: [0; MAX_DIGEST_SIZE],
                expected: pcr.digest.as_ref(),
            });
        }
        let mut replay = Self {
            registers,
            zero: PcrZero::Reset,
        };
        let mut measured = false;
        let mut count = 0;
        while !log.0.is_empty() {
            count += 1;
            ensure!(count <= 65_536, "too many EFI events");
            let event = log
                .event(&hashes)
                .with_context(|| format!("invalid EFI event {count}"))?;
            measured |= event.kind != Log::NO_ACTION;
            replay
                .apply(&event)
                .with_context(|| format!("EFI event {count}"))?;
        }
        ensure!(measured, "event log contains no measurements");
        for pcr in replay.registers {
            ensure!(
                &pcr.value[..pcr.hash.size()] == pcr.expected,
                "event log mismatch at {}:{}",
                pcr.hash,
                pcr.index
            );
        }
        Ok(())
    }

    fn set_locality(&mut self, locality: u8) {
        for pcr in self.registers.iter_mut().filter(|pcr| pcr.index == 0) {
            pcr.value[pcr.hash.size() - 1] = locality;
        }
        self.zero = PcrZero::LocalitySet;
    }

    fn apply(&mut self, event: &Event) -> Result<()> {
        if event.kind == Log::NO_ACTION {
            ensure!(
                !event.data.starts_with(Log::SPEC_ID),
                "duplicate Spec ID event"
            );
            if event.data.starts_with(b"StartupLocality") {
                let Some(&[locality @ (0 | 3)]) = event.data.strip_prefix(b"StartupLocality\0")
                else {
                    anyhow::bail!("invalid StartupLocality data");
                };
                ensure!(
                    event.index == 0 && matches!(self.zero, PcrZero::Reset),
                    "misplaced StartupLocality"
                );
                self.set_locality(locality);
            }
            return Ok(());
        }
        if event.kind == Log::HCRTM {
            ensure!(
                event.index == 0
                    && !matches!(self.zero, PcrZero::Extended)
                    && event.data == b"HCRTM",
                "invalid H-CRTM event"
            );
            self.set_locality(4);
        }
        if event.index == 0 {
            self.zero = PcrZero::Extended;
        }
        if event.kind == Log::SEPARATOR {
            ensure!(
                event.data == [0; 4] || event.data == [0xff; 4],
                "invalid or failed EFI separator"
            );
        }
        for pcr in self
            .registers
            .iter_mut()
            .filter(|pcr| pcr.index == event.index)
        {
            let (_, digest) = event
                .digests
                .iter()
                .find(|(hash, _)| *hash == pcr.hash)
                .with_context(|| format!("missing digest at {}:{}", pcr.hash, pcr.index))?;
            if matches!(
                event.kind,
                Log::SEPARATOR
                    | Log::ACTION
                    | Log::S_CRTM_VERSION
                    | Log::EFI_VARIABLE_DRIVER_CONFIG
                    | Log::EFI_GPT
                    | Log::EFI_ACTION
            ) {
                ensure!(
                    pcr.hash.digest_tpm2b(&[event.data])?.as_ref() == *digest,
                    "event data mismatch at {}:{}",
                    pcr.hash,
                    pcr.index
                );
            }
            let value = &mut pcr.value[..pcr.hash.size()];
            let next = pcr.hash.digest_tpm2b(&[value, digest])?;
            value.copy_from_slice(&next);
        }
        Ok(())
    }
}
