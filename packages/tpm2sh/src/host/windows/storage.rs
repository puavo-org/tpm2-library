// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use std::{fs::File, path::Path};
use tpm2_cli::PrivateStateDirectory;

pub(crate) struct StateDirectory(PrivateStateDirectory);

impl StateDirectory {
    const LOCK: &str = ".tpm.state.lock";
    const STATE: &str = "tpm.state";
    const TEMP: &str = ".tpm.state.tmp";

    pub(crate) fn open(path: &Path) -> Result<Self> {
        PrivateStateDirectory::open(path, Self::LOCK)
            .map(Self)
            .context("opening --state directory")
    }

    pub(crate) fn open_state(&self, provisioning: bool) -> Result<Option<File>> {
        let file = self.0.open_file(Self::STATE).context("opening TPM state")?;
        ensure!(
            !provisioning || file.is_none(),
            "cannot provision an existing TPM state"
        );
        Ok(file)
    }

    pub(crate) fn replace_state(&self, bytes: &[u8]) -> Result<()> {
        self.0.replace_file(Self::STATE, Self::TEMP, bytes)
    }
}
