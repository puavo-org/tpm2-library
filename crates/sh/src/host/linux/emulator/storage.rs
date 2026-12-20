// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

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

/// Locked directory for the lifetime of the emulator.
pub(crate) struct StateDirectory(File);

impl StateDirectory {
    const STATE: &str = "emulator.state";
    const TEMP: &str = ".emulator.state.tmp";

    pub(crate) fn open(path: &Path) -> Result<Self> {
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
        Ok(Self(directory))
    }

    pub(crate) fn open_state(&self, provisioning: bool) -> Result<Option<File>> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let fd = match openat(&self.0, Self::STATE, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        ensure!(!provisioning, "cannot provision an existing emulator state");
        let file = File::from(fd);
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.nlink() == 1
                && metadata.uid() == geteuid().as_raw()
                && metadata.mode() & 0o7777 == 0o600,
            "expected an owner-only emulator state file with mode 0600"
        );
        Ok(Some(file))
    }

    pub(crate) fn replace_state(&self, bytes: &[u8]) -> Result<()> {
        let dir = &self.0;
        match unlinkat(dir, Self::TEMP, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let mut file = File::from(openat(dir, Self::TEMP, flags, mode)?);
        fchmod(&file, mode)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        renameat(dir, Self::TEMP, dir, Self::STATE)?;
        dir.sync_all()?;
        Ok(())
    }
}
