// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result};
use std::fs::File;
use zeroize::Zeroizing;

#[cfg(unix)]
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
#[cfg(windows)]
use {
    std::{fs::OpenOptions, io, os::windows::io::AsRawHandle},
    windows_sys::Win32::System::Console::{ENABLE_ECHO_INPUT, GetConsoleMode, SetConsoleMode},
};

pub(super) struct NoEcho {
    tty: File,
    #[cfg(unix)]
    original: Termios,
    #[cfg(windows)]
    original: u32,
}

impl NoEcho {
    pub(super) fn prompt(label: &str) -> Result<Zeroizing<String>> {
        // rpassword writes the prompt before it configures the terminal.
        let _guard = Self::disable().context("disabling echo on the controlling terminal")?;
        rpassword::prompt_password(label)
            .map(Zeroizing::new)
            .context("reading password from the controlling terminal")
    }

    #[cfg(unix)]
    fn disable() -> Result<Self> {
        let tty = File::open("/dev/tty")?;
        let original = tcgetattr(&tty)?;
        let mut hidden = original.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        tcsetattr(&tty, OptionalActions::Now, &hidden)?;
        Ok(Self { tty, original })
    }

    #[cfg(windows)]
    fn disable() -> Result<Self> {
        let tty = OpenOptions::new().read(true).write(true).open("CONIN$")?;
        let mut original = 0;
        let handle = tty.as_raw_handle();
        if unsafe { GetConsoleMode(handle, &raw mut original) } == 0
            || unsafe { SetConsoleMode(handle, original & !ENABLE_ECHO_INPUT) } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self { tty, original })
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        #[cfg(unix)]
        let failed = tcsetattr(&self.tty, OptionalActions::Now, &self.original).is_err();
        #[cfg(windows)]
        let failed = unsafe { SetConsoleMode(self.tty.as_raw_handle(), self.original) } == 0;
        if failed {
            log::error!("could not restore terminal settings");
        }
    }
}
