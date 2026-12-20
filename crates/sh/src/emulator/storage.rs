// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, ObjectStore, Profile};
use crate::{host::emulator::storage::StateDirectory, io::read_bounded};
use anyhow::{Context, Result};
use std::path::Path;
use tpm2_protocol::{data::TpmRc, frame::TpmCommand};
use tpm2_service::{TpmEngine, TpmLocality, TpmOutcome, TpmReset};

pub(crate) struct PersistentEmulator {
    directory: StateDirectory,
    emulator: Emulator,
    startup_clear: bool,
}

impl PersistentEmulator {
    pub(crate) fn open(
        path: &Path,
        startup_clear: bool,
        profile: Profile,
        issuer: Option<(&Path, &Path)>,
    ) -> Result<Self> {
        if issuer.is_some() {
            profile.check_provisioning()?;
        }
        let directory = StateDirectory::open(path)?;
        let objects = if let Some(file) = directory.open_state(issuer.is_some())? {
            let bytes =
                read_bounded(file, ObjectStore::MAX_STATE).context("reading emulator state")?;
            ObjectStore::decode(&bytes, &profile).context("invalid emulator state")?
        } else {
            let mut store = ObjectStore::default();
            if let Some((cert, key)) = issuer {
                store
                    .provision(&profile, cert, key)
                    .context("cannot provision EK certificates")?;
            }
            store.dirty = true;
            store
        };
        let mut server = Self {
            directory,
            startup_clear,
            emulator: Emulator::new(profile, objects),
        };
        server.commit()?;
        Ok(server)
    }

    fn commit(&mut self) -> Result<()> {
        let objects = &mut self.emulator.objects;
        if !objects.dirty {
            return Ok(());
        }
        let bytes = objects.encode(&self.emulator.profile)?;
        self.directory.replace_state(&bytes)?;
        objects.dirty = false;
        Ok(())
    }
}

impl TpmReset for PersistentEmulator {
    fn reset(&mut self) -> Result<(), TpmRc> {
        self.emulator.reset(self.startup_clear)
    }
}

impl TpmEngine for PersistentEmulator {
    type Error = anyhow::Error;

    fn execute(
        &mut self,
        locality: TpmLocality,
        command: &TpmCommand,
        response: &mut [u8],
    ) -> Result<TpmOutcome> {
        let outcome = self.emulator.execute(locality, command, response)?;
        self.commit().context("cannot commit emulator state")?;
        Ok(outcome)
    }
}
