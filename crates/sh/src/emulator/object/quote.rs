// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Emulator;
use std::time::Instant;
use tpm2_protocol::data::TpmRc;

pub(super) struct Clock {
    started: Instant,
    pub(super) offset: u64,
    pub(super) reset_count: u32,
    pub(super) restart_count: u32,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            offset: 0,
            reset_count: 0,
            restart_count: 0,
        }
    }
}

impl Clock {
    pub(super) fn millis(&self) -> Result<u64, TpmRc> {
        let elapsed =
            u64::try_from(self.started.elapsed().as_millis()).map_err(|_| Emulator::FAILURE)?;
        self.offset.checked_add(elapsed).ok_or(Emulator::FAILURE)
    }
}
