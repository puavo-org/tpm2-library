// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, ObjectStore, Profile};
use crate::io::read_bounded;
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{AtFlags, Mode, OFlags, fchmod, openat, renameat, unlinkat},
    io::Errno,
    process::geteuid,
};
use std::{
    fs::{DirBuilder, File},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
use tpm2_protocol::{data::TpmRc, frame::TpmCommand};
use tpm2_service::{TpmEngine, TpmLocality, TpmOutcome, TpmReset};

pub(crate) struct PersistentEmulator {
    directory: File,
    emulator: Emulator,
    startup_clear: bool,
}

impl PersistentEmulator {
    const STATE: &str = "emulator.state";
    const TEMP: &str = ".emulator.state.tmp";

    pub(crate) fn open(
        path: &Path,
        startup_clear: bool,
        profile: Profile,
        issuer: Option<(&Path, &Path)>,
    ) -> Result<Self> {
        if issuer.is_some() {
            profile.check_provisioning()?;
        }
        DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        let directory = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o022 == 0,
            "--state directory must be owned by the current user and not writable by others"
        );
        directory
            .try_lock()
            .context("cannot lock --state directory")?;
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let objects = match openat(&directory, Self::STATE, flags, Mode::empty()) {
            Ok(fd) => {
                ensure!(
                    issuer.is_none(),
                    "cannot provision an existing emulator state"
                );
                let file = File::from(fd);
                let metadata = file.metadata()?;
                ensure!(
                    metadata.is_file()
                        && metadata.nlink() == 1
                        && metadata.uid() == geteuid().as_raw()
                        && metadata.mode() & 0o7777 == 0o600,
                    "expected an owner-only emulator state file with mode 0600"
                );
                let bytes =
                    read_bounded(file, ObjectStore::MAX_STATE).context("reading emulator state")?;
                ObjectStore::decode(&bytes, &profile).context("invalid emulator state")?
            }
            Err(Errno::NOENT) => {
                let mut store = ObjectStore::default();
                if let Some((cert, key)) = issuer {
                    store
                        .provision(&profile, cert, key)
                        .context("cannot provision EK certificates")?;
                }
                store.dirty = true;
                store
            }
            Err(error) => return Err(error.into()),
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
        let dir = &self.directory;
        match unlinkat(dir, Self::TEMP, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let mut file = File::from(openat(dir, Self::TEMP, flags, mode)?);
        fchmod(&file, mode)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        renameat(dir, Self::TEMP, dir, Self::STATE)?;
        dir.sync_all()?;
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
