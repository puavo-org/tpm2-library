// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Service;
use openssl::sha::{Sha256, sha256};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    basic::TpmHandle,
    data::{
        Tpm2bDigest, TpmAlgId, TpmRc, TpmRcBase, TpmRcIndex, TpmRh, TpmSu, TpmlPcrSelection,
        TpmsPcrSelect, TpmsPcrSelection, TpmtHa, TpmuHa,
    },
    frame::{
        TpmPcrEventCommand, TpmPcrEventResponse, TpmPcrExtendCommand, TpmPcrExtendResponse,
        TpmPcrReadCommand, TpmPcrReadResponse, TpmPcrResetCommand, TpmPcrResetResponse,
    },
};
use tpm2_service::TpmLocality;

#[derive(Default)]
pub(super) struct PcrBank {
    values: [[u8; Service::DIGEST_SIZE]; Self::COUNT as usize],
    counter: u32,
}

impl PcrBank {
    pub(super) const COUNT: u32 = crate::pcr::PCR_COUNT as u32;
    pub(super) const WIDTH: u32 = Self::COUNT / 8;
    const READ_LIMIT: usize = 8;
    const LOCALITY: TpmRc = TpmRc::Warn(TpmRcBase::Locality);
    const HASH: TpmRc = Service::indexed(TpmRcBase::Hash, TpmRcIndex::Parameter(1));
    const HANDLE: TpmRc = Service::indexed(TpmRcBase::Value, TpmRcIndex::Handle(1));

    pub(super) fn startup(&mut self, startup: TpmSu, locality: TpmLocality) {
        if startup == TpmSu::Clear {
            *self = Self::default();
            self.values[0][Service::DIGEST_SIZE - 1] = locality.into();
        }
        self.values[16].fill(0);
        self.values[17..=22].fill([0xff; Service::DIGEST_SIZE]);
        self.values[23].fill(0);
    }

    pub(super) fn selection() -> Result<TpmsPcrSelection, TpmRc> {
        Ok(TpmsPcrSelection {
            hash: TpmAlgId::Sha256,
            pcr_select: TpmsPcrSelect::try_from(&[0xff; Self::WIDTH as usize][..])
                .map_err(|_| Service::FAILURE)?,
        })
    }

    fn validate(selection: TpmsPcrSelection, parameter: u8) -> Result<(), TpmRc> {
        let index = TpmRcIndex::Parameter(parameter);
        if selection.hash != TpmAlgId::Sha256 {
            return Err(Service::indexed(TpmRcBase::Hash, index));
        }
        if selection.pcr_select.len() != Self::WIDTH as usize {
            return Err(Service::indexed(TpmRcBase::Size, index));
        }
        Ok(())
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
        for selection in selections.iter() {
            Self::validate(*selection, parameter)?;
            for index in selection.pcr_select.indices() {
                hash.update(&self.values[index as usize])
                    .map_err(|_| Service::FAILURE)?;
            }
        }
        hash.finish().map_err(|_| Service::FAILURE)
    }

    pub(super) fn read(&self, request: &TpmPcrReadCommand) -> Result<TpmPcrReadResponse, TpmRc> {
        let mut response = TpmPcrReadResponse {
            pcr_update_counter: self.counter.into(),
            ..TpmPcrReadResponse::default()
        };
        for selection in request.pcr_selection_in.iter() {
            Self::validate(*selection, 1)?;
            let mut mask = [0; Self::WIDTH as usize];
            for index in selection.pcr_select.indices() {
                if response.pcr_values.len() == Self::READ_LIMIT {
                    break;
                }
                let index = index as usize;
                let value = Tpm2bDigest::try_from(self.values[index].as_slice())
                    .map_err(|_| Service::FAILURE)?;
                response
                    .pcr_values
                    .try_push(value)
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

    fn extend_digest(
        &mut self,
        handle: TpmHandle,
        locality: TpmLocality,
        digest: &[u8],
    ) -> Result<(), TpmRc> {
        let index = handle.value();
        if index == TpmRh::Null.value() {
            return Ok(());
        }
        let value = self.values.get_mut(index as usize).ok_or(Self::HANDLE)?;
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
        let mut hash = Sha256::new();
        hash.update(value);
        hash.update(digest);
        *value = hash.finish();
        self.counter = self.counter.wrapping_add(1);
        Ok(())
    }

    pub(super) fn extend(
        &mut self,
        request: &TpmPcrExtendCommand,
        locality: TpmLocality,
    ) -> Result<TpmPcrExtendResponse, TpmRc> {
        let [entry] = &request.digests[..] else {
            return Err(Service::SIZE);
        };
        let TpmtHa {
            hash_alg: TpmAlgId::Sha256,
            digest: TpmuHa::Digest(bytes),
        } = entry
        else {
            return Err(Self::HASH);
        };
        self.extend_digest(request.handles[0], locality, bytes)?;
        Ok(TpmPcrExtendResponse::default())
    }

    pub(super) fn event(
        &mut self,
        request: &TpmPcrEventCommand,
        locality: TpmLocality,
    ) -> Result<TpmPcrEventResponse, TpmRc> {
        let digest = sha256(&request.event_data);
        let mut response = TpmPcrEventResponse::default();
        response
            .digests
            .try_push(TpmtHa {
                hash_alg: TpmAlgId::Sha256,
                digest: TpmuHa::Digest(digest.as_slice().try_into().map_err(|_| Service::FAILURE)?),
            })
            .map_err(|_| Service::FAILURE)?;
        self.extend_digest(request.handles[0], locality, &digest)?;
        Ok(response)
    }

    pub(super) fn reset(
        &mut self,
        request: TpmPcrResetCommand,
        locality: TpmLocality,
    ) -> Result<TpmPcrResetResponse, TpmRc> {
        let index = request.handles[0].value();
        let value = self.values.get_mut(index as usize).ok_or(Self::HANDLE)?;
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
        value.fill(0);
        self.counter = self.counter.wrapping_add(1);
        Ok(TpmPcrResetResponse::default())
    }
}
