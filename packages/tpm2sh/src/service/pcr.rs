// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Service;
use crate::pcr::PCR_COUNT;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    basic::{TpmHandle, TpmList},
    data::{
        Tpm2bDigest, TpmAlgId, TpmRc, TpmRcBase, TpmRcIndex, TpmRh, TpmSu, TpmlDigest,
        TpmlDigestValues, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection, TpmtHa, TpmuHa,
    },
    frame::{
        TpmPcrEventCommand, TpmPcrEventResponse, TpmPcrExtendCommand, TpmPcrExtendResponse,
        TpmPcrReadCommand, TpmPcrReadResponse, TpmPcrResetCommand, TpmPcrResetResponse,
    },
};
use tpm2_service::TpmLocality;

struct Bank {
    hash: TpmHash,
    values: [[u8; Service::MAX_DIGEST_SIZE]; PCR_COUNT as usize],
}

impl Bank {
    fn value(&self, index: usize) -> &[u8] {
        &self.values[index][..self.hash.size()]
    }

    fn selected(&self, select: &TpmsPcrSelect) -> impl Iterator<Item = (usize, &[u8])> {
        select.indices().map(|index| {
            let index = index as usize;
            (index, self.value(index))
        })
    }

    fn startup(&mut self, startup: TpmSu, locality: TpmLocality) {
        if startup == TpmSu::Clear {
            self.values.fill([0; Service::MAX_DIGEST_SIZE]);
            self.values[0][self.hash.size() - 1] = locality.into();
        }
        self.values[16].fill(0);
        self.values[17..=22].fill([0xff; Service::MAX_DIGEST_SIZE]);
        self.values[23].fill(0);
    }
}

pub(super) struct Pcrs {
    banks: Vec<Bank>,
    counter: u32,
}

impl Pcrs {
    pub(super) const COUNT: u32 = PCR_COUNT as u32;
    pub(super) const WIDTH: u32 = Self::COUNT / 8;
    const LOCALITY: TpmRc = TpmRc::Warn(TpmRcBase::Locality);
    const HASH: TpmRc = Service::indexed(TpmRcBase::Hash, TpmRcIndex::Parameter(1));
    const HANDLE: TpmRc = Service::indexed(TpmRcBase::Value, TpmRcIndex::Handle(1));

    pub(super) fn new(hashes: &[TpmHash]) -> Self {
        let banks = hashes
            .iter()
            .map(|&hash| Bank {
                hash,
                values: [[0; Service::MAX_DIGEST_SIZE]; PCR_COUNT as usize],
            })
            .collect();
        Self { banks, counter: 0 }
    }

    pub(super) fn startup(&mut self, startup: TpmSu, locality: TpmLocality) {
        if startup == TpmSu::Clear {
            self.counter = 0;
        }
        for bank in &mut self.banks {
            bank.startup(startup, locality);
        }
    }

    pub(super) fn selections(&self) -> Result<TpmlPcrSelection, TpmRc> {
        let pcr_select = TpmsPcrSelect::try_from(&[0xff; Self::WIDTH as usize][..])
            .map_err(|_| Service::FAILURE)?;
        let mut selections = TpmlPcrSelection::new();
        for bank in &self.banks {
            selections
                .try_push(TpmsPcrSelection {
                    hash: bank.hash.into(),
                    pcr_select,
                })
                .map_err(|_| Service::FAILURE)?;
        }
        Ok(selections)
    }

    fn selected_bank(&self, selection: TpmsPcrSelection, parameter: u8) -> Result<&Bank, TpmRc> {
        let index = TpmRcIndex::Parameter(parameter);
        let bank = self
            .banks
            .iter()
            .find(|bank| TpmAlgId::from(bank.hash) == selection.hash)
            .ok_or_else(|| Service::indexed(TpmRcBase::Hash, index))?;
        if selection.pcr_select.len() != Self::WIDTH as usize {
            return Err(Service::indexed(TpmRcBase::Size, index));
        }
        Ok(bank)
    }

    pub(super) fn counter(&self) -> u32 {
        self.counter
    }

    pub(super) fn digest(
        &self,
        selections: &TpmlPcrSelection,
        parameter: u8,
        algorithm: TpmHash,
    ) -> Result<Tpm2bDigest, TpmRc> {
        let mut hash = algorithm.hasher().map_err(|_| Service::FAILURE)?;
        for &selection in selections.iter() {
            let bank = self.selected_bank(selection, parameter)?;
            for (_, value) in bank.selected(&selection.pcr_select) {
                hash.update(value).map_err(|_| Service::FAILURE)?;
            }
        }
        hash.finish().map_err(|_| Service::FAILURE)
    }

    pub(super) fn read(&self, request: &TpmPcrReadCommand) -> Result<TpmPcrReadResponse, TpmRc> {
        let mut response = TpmPcrReadResponse {
            pcr_update_counter: self.counter.into(),
            ..TpmPcrReadResponse::default()
        };
        for &selection in request.pcr_selection_in.iter() {
            let bank = self.selected_bank(selection, 1)?;
            let mut mask = [0; Self::WIDTH as usize];
            let room = TpmlDigest::CAPACITY - response.pcr_values.len();
            for (index, value) in bank.selected(&selection.pcr_select).take(room) {
                response
                    .pcr_values
                    .try_push(Tpm2bDigest::try_from(value).map_err(|_| Service::FAILURE)?)
                    .map_err(|_| Service::FAILURE)?;
                mask[index / 8] |= 1 << (index % 8);
            }
            response
                .pcr_selection_out
                .try_push(TpmsPcrSelection {
                    hash: selection.hash,
                    pcr_select: TpmsPcrSelect::try_from(mask.as_slice())
                        .map_err(|_| Service::FAILURE)?,
                })
                .map_err(|_| Service::FAILURE)?;
        }
        Ok(response)
    }

    fn extend_digests(
        &mut self,
        handle: TpmHandle,
        locality: TpmLocality,
        digests: &TpmlDigestValues,
    ) -> Result<(), TpmRc> {
        let index = handle.value();
        if index == TpmRh::Null.value() {
            return Ok(());
        }
        if index >= Self::COUNT {
            return Err(Self::HANDLE);
        }
        let locality = u8::from(locality);
        let allowed = match index {
            17 | 18 => matches!(locality, 2..=4),
            19 => matches!(locality, 2 | 3),
            20 => matches!(locality, 1..=3),
            21 | 22 => locality == 2,
            _ => true,
        };
        if !allowed {
            return Err(Self::LOCALITY);
        }
        let index = index as usize;
        // Commit only after every digest has been validated and extended.
        let mut pending = TpmList::<(usize, Tpm2bDigest), { TpmlDigestValues::CAPACITY }>::new();
        for entry in digests.iter() {
            let TpmuHa::Digest(bytes) = &entry.digest else {
                return Err(Self::HASH);
            };
            let (slot, bank) = self
                .banks
                .iter()
                .enumerate()
                .find(|(_, bank)| TpmAlgId::from(bank.hash) == entry.hash_alg)
                .ok_or(Self::HASH)?;
            let current = pending
                .iter()
                .rfind(|(prior, _)| *prior == slot)
                .map_or_else(|| bank.value(index), |(_, digest)| digest.as_ref());
            let next = bank
                .hash
                .digest_tpm2b(&[current, bytes])
                .map_err(|_| Service::FAILURE)?;
            pending
                .try_push((slot, next))
                .map_err(|_| Service::FAILURE)?;
        }
        for (slot, value) in pending.iter() {
            self.banks[*slot].values[index][..value.len()].copy_from_slice(value);
            self.counter = self.counter.wrapping_add(1);
        }
        Ok(())
    }

    pub(super) fn extend(
        &mut self,
        request: &TpmPcrExtendCommand,
        locality: TpmLocality,
    ) -> Result<TpmPcrExtendResponse, TpmRc> {
        self.extend_digests(request.handles[0], locality, &request.digests)?;
        Ok(TpmPcrExtendResponse::default())
    }

    pub(super) fn event(
        &mut self,
        request: &TpmPcrEventCommand,
        locality: TpmLocality,
    ) -> Result<TpmPcrEventResponse, TpmRc> {
        let mut response = TpmPcrEventResponse::default();
        for bank in &self.banks {
            let digest = bank
                .hash
                .digest_tpm2b(&[&request.event_data])
                .map_err(|_| Service::FAILURE)?;
            response
                .digests
                .try_push(TpmtHa {
                    hash_alg: bank.hash.into(),
                    digest: TpmuHa::Digest(digest),
                })
                .map_err(|_| Service::FAILURE)?;
        }
        self.extend_digests(request.handles[0], locality, &response.digests)?;
        Ok(response)
    }

    pub(super) fn reset(
        &mut self,
        request: TpmPcrResetCommand,
        locality: TpmLocality,
    ) -> Result<TpmPcrResetResponse, TpmRc> {
        let index = request.handles[0].value();
        if index >= Self::COUNT {
            return Err(Self::HANDLE);
        }
        let locality = u8::from(locality);
        let allowed = match index {
            16 | 23 => locality <= 3,
            17..=19 => locality == 4,
            20..=22 => matches!(locality, 2..=4),
            _ => false,
        };
        if !allowed {
            return Err(Self::LOCALITY);
        }
        for bank in &mut self.banks {
            bank.values[index as usize].fill(0);
        }
        self.counter = self.counter.wrapping_add(1);
        Ok(TpmPcrResetResponse::default())
    }
}
