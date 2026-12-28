// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{RECORD, STAGING};
use anyhow::{Context, Result};
use std::{fs::File, path::Path};
use tpm2_cli::PrivateStateDirectory;

pub(super) struct Directory(PrivateStateDirectory);

impl Directory {
    const LOCK: &str = ".credential.lock";

    pub(super) fn open(path: &Path) -> Result<Self> {
        PrivateStateDirectory::open(path, Self::LOCK)
            .map(Self)
            .context("opening FIDO2 state directory")
    }

    pub(super) fn open_record(&self) -> Result<Option<File>> {
        self.0.open_file(RECORD).context("opening FIDO2 state file")
    }

    pub(super) fn replace_record(&self, bytes: &[u8]) -> Result<()> {
        self.0
            .replace_file(RECORD, STAGING, bytes)
            .context("writing FIDO2 state file")
    }
}
