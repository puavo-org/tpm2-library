// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Result, ensure};
use ctap_types::Bytes;
use serde::{Deserialize, Serialize};
use std::{io::Read, path::Path};
use tpm2_tpmkey::MAX_KEY_FILE_SIZE;

#[cfg_attr(unix, path = "../host/unix/fido2_store.rs")]
#[cfg_attr(windows, path = "../host/windows/fido2_store.rs")]
mod platform;

const RECORD: &str = "credential.json";
const STAGING: &str = ".credential.tmp";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub rp_id_hash: [u8; 32],
    pub id: [u8; 32],
    pub user_handle: Bytes<64>,
    pub key_der: String,
}

pub(super) struct Store(platform::Directory);

impl Store {
    const MAX_RECORD_SIZE: u64 = 2 * MAX_KEY_FILE_SIZE as u64 + 1024;

    pub fn open(path: &Path) -> Result<Self> {
        platform::Directory::open(path).map(Self)
    }

    pub fn read(&self) -> Result<Option<Record>> {
        let Some(file) = self.0.open_record()? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(Self::MAX_RECORD_SIZE + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            u64::try_from(bytes.len())? <= Self::MAX_RECORD_SIZE,
            "FIDO2 record too large"
        );
        let record: Record = serde_json::from_slice(&bytes)?;
        ensure!(
            !record.user_handle.is_empty() && record.key_der.len() <= 2 * MAX_KEY_FILE_SIZE,
            "invalid FIDO2 record"
        );
        Ok(Some(record))
    }

    pub fn write(&self, record: &Record) -> Result<()> {
        self.0.replace_record(&serde_json::to_vec(record)?)
    }
}
