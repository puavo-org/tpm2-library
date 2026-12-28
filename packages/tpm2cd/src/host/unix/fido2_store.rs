// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{RECORD, STAGING};
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat},
    io::Errno,
    process::geteuid,
};
use std::{fs::File, io::Write, os::unix::fs::MetadataExt, path::Path};

pub(super) struct Directory(File);

impl Directory {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let directory = File::from(open(path, flags, Mode::empty())?);
        let metadata = directory.metadata()?;
        ensure!(
            metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o7777 == 0o700,
            "FIDO2 state directory must be owned by this user with mode 0700"
        );
        directory.try_lock().context("lock FIDO2 state directory")?;
        Ok(Self(directory))
    }

    pub(super) fn open_record(&self) -> Result<Option<File>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match openat(&self.0, RECORD, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.nlink() == 1
                && metadata.uid() == geteuid().as_raw()
                && metadata.mode() & 0o7777 == 0o600,
            "expected an owner-only FIDO2 state file with mode 0600"
        );
        Ok(Some(file))
    }

    pub(super) fn replace_record(&self, bytes: &[u8]) -> Result<()> {
        self.remove_staging()?;
        let result = self.stage(bytes);
        if result.is_err()
            && let Err(error) = self.remove_staging()
        {
            log::warn!("FIDO2 state cleanup failed: {error:#}");
        }
        result
    }

    fn stage(&self, bytes: &[u8]) -> Result<()> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let mut file = File::from(openat(&self.0, STAGING, flags, mode)?);
        rustix::fs::fchmod(&file, mode)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        renameat(&self.0, STAGING, &self.0, RECORD)?;
        self.0.sync_all()?;
        Ok(())
    }

    fn remove_staging(&self) -> Result<()> {
        match unlinkat(&self.0, STAGING, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}
