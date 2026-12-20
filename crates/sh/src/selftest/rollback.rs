// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Journal of the changes made by the self-test, and their rollback.

use super::PCR;
use crate::{
    error::device_err,
    pcr::read_all_pcrs,
    task::{TaskContext, TaskState},
};
use anyhow::{Result, anyhow, bail};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_protocol::{
    basic::TpmHandle,
    data::{Tpm2bDigest, Tpm2bName, TpmAlgId, TpmHt, TpmRcBase},
    frame::{TpmPcrResetCommand, TpmPcrResetResponse},
};

/// The state that the rollback restores.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    /// Persistent handles and their names.
    persistent: BTreeMap<TpmHandle, Tpm2bName>,
    /// Transient handles.
    transient: BTreeSet<TpmHandle>,
    /// The value of the PCR in each bank.
    pcr: BTreeMap<TpmAlgId, Tpm2bDigest>,
}

impl Snapshot {
    fn persistent_names(device: &mut TpmDevice) -> Result<BTreeMap<TpmHandle, Tpm2bName>> {
        let mut persistent = BTreeMap::new();
        for handle in device
            .fetch_handles(TpmHt::Persistent)
            .map_err(device_err)?
        {
            let (_, name) = device.read_public(handle).map_err(device_err)?;
            persistent.insert(handle, name);
        }
        Ok(persistent)
    }

    pub(super) fn take(device: &mut TpmDevice) -> Result<Self> {
        let persistent = Self::persistent_names(device)?;
        let transient = device
            .fetch_handles(TpmHt::Transient)
            .map_err(device_err)?
            .into_iter()
            .collect();
        let pcr = read_all_pcrs(device)?
            .into_iter()
            .filter_map(|(alg, bank)| bank.get(&PCR).map(|&digest| (alg, digest)))
            .collect();
        Ok(Self {
            persistent,
            transient,
            pcr,
        })
    }

    /// Returns `true` if the PCR is in its reset state in every bank, so that
    /// `TPM2_PCR_Reset` restores it.
    pub(super) fn pcr_is_reset(&self) -> bool {
        !self.pcr.is_empty()
            && self
                .pcr
                .values()
                .all(|digest| digest.iter().all(|&byte| byte == 0))
    }

    /// Describes how `self` differs from the expected snapshot.
    fn diff(&self, expected: &Self, errors: &mut Vec<String>) {
        for (handle, name) in &self.persistent {
            match expected.persistent.get(handle) {
                None => errors.push(format!("persistent {handle:08x} left behind")),
                Some(other) if other != name => {
                    errors.push(format!("persistent {handle:08x} was replaced"));
                }
                Some(_) => {}
            }
        }
        for handle in expected.persistent.keys() {
            if !self.persistent.contains_key(handle) {
                errors.push(format!("persistent {handle:08x} is missing"));
            }
        }
        for handle in self.transient.difference(&expected.transient) {
            errors.push(format!("transient {handle:08x} left behind"));
        }
        if self.pcr != expected.pcr {
            errors.push(format!("PCR {PCR} was not restored"));
        }
    }
}

/// The changes made by the self-test that are not yet rolled back.
///
/// Transient objects are not journaled: every transient handle missing from
/// the snapshot is flushed.
#[derive(Default)]
pub(super) struct Journal {
    persistent: BTreeMap<TpmHandle, Tpm2bName>,
    pcr: bool,
}

impl Journal {
    /// Journals the persistent handles missing from the snapshot.
    pub(super) fn adopt_persistent(
        &mut self,
        device: &mut TpmDevice,
        baseline: &Snapshot,
    ) -> Result<()> {
        for (handle, name) in Snapshot::persistent_names(device)? {
            if !baseline.persistent.contains_key(&handle) {
                self.persistent.entry(handle).or_insert(name);
            }
        }
        Ok(())
    }

    /// Journals an extended PCR. Call this before extending it.
    pub(super) fn pcr(&mut self) {
        self.pcr = true;
    }

    /// Rolls back transient objects and the PCR, and checks the
    /// device against `expected`.
    ///
    /// Failed rollback actions stay journaled.
    ///
    /// # Errors
    ///
    /// Returns an error listing the failed actions and the differences.
    pub(super) fn rollback_case(
        &mut self,
        device: &mut TpmDevice,
        expected: &Snapshot,
    ) -> Result<()> {
        let mut errors = Vec::new();
        {
            let mut context = TaskContext::new(Some(device), None, None, HashMap::new())?;
            let (device, task) = context.parts()?;
            self.undo_case(device, task, expected, &mut errors);
        }
        Self::verify(device, expected, &mut errors);
        Self::finish(&errors)
    }

    /// Rolls back every journaled change, and checks the device against
    /// `baseline`.
    ///
    /// # Errors
    ///
    /// Returns an error listing the failed actions and the differences.
    pub(super) fn rollback(&mut self, device: &mut TpmDevice, baseline: &Snapshot) -> Result<()> {
        let mut errors = Vec::new();
        {
            let mut context = TaskContext::new(Some(device), None, None, HashMap::new())?;
            let (device, task) = context.parts()?;
            self.undo_case(device, task, baseline, &mut errors);
            self.persistent
                .retain(|handle, name| match evict(device, task, *handle, name) {
                    Ok(()) => false,
                    Err(error) => {
                        errors.push(format!("persistent {handle:08x}: {error:#}"));
                        true
                    }
                });
        }
        Self::verify(device, baseline, &mut errors);
        Self::finish(&errors)
    }

    fn undo_case(
        &mut self,
        device: &mut TpmDevice,
        task: &mut TaskState,
        expected: &Snapshot,
        errors: &mut Vec<String>,
    ) {
        match device.fetch_handles(TpmHt::Transient) {
            Ok(handles) => {
                for handle in handles {
                    if expected.transient.contains(&handle) {
                        continue;
                    }
                    if let Err(error) = device.flush_context(handle) {
                        errors.push(format!("transient {handle:08x}: {:#}", device_err(error)));
                    }
                }
            }
            Err(error) => errors.push(format!("{:#}", device_err(error))),
        }

        if self.pcr {
            match reset_pcr(device, task) {
                Ok(()) => self.pcr = false,
                Err(error) => errors.push(format!("PCR {PCR}: {error:#}")),
            }
        }
    }

    fn verify(device: &mut TpmDevice, expected: &Snapshot, errors: &mut Vec<String>) {
        match Snapshot::take(device) {
            Ok(now) => now.diff(expected, errors),
            Err(error) => errors.push(format!("{error:#}")),
        }
    }

    fn finish(errors: &[String]) -> Result<()> {
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }
}

/// Evicts a persistent object, if it is still the journaled one.
fn evict(
    device: &mut TpmDevice,
    task: &mut TaskState,
    persistent: TpmHandle,
    name: &Tpm2bName,
) -> Result<()> {
    match device.read_public(persistent) {
        Ok((public, current)) if &current == name => {
            task.remember_object_name(persistent, &public, current)?;
        }
        Ok(_) => bail!("replaced by another object, left in place"),
        Err(TpmDeviceError::TpmRc(rc)) if rc.base() == TpmRcBase::Handle => return Ok(()),
        Err(error) => return Err(device_err(error)),
    }
    task.evict_control(device, persistent, persistent)
}

fn reset_pcr(device: &mut TpmDevice, task: &mut TaskState) -> Result<()> {
    let pcr = TpmHandle::new(PCR);
    let cmd = TpmPcrResetCommand { handles: [pcr] };
    let auth = task.auth_for(pcr);
    task.execute(device, &cmd, Some(&auth))?
        .unmarshal::<TpmPcrResetResponse>()?;
    Ok(())
}
