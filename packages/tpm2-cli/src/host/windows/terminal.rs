// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use std::{fs::OpenOptions, io, os::windows::io::AsRawHandle};
use windows_sys::Win32::System::Console::{ENABLE_ECHO_INPUT, GetConsoleMode, SetConsoleMode};

pub(crate) fn hide_echo() -> io::Result<impl Drop> {
    let input = OpenOptions::new().read(true).write(true).open("CONIN$")?;
    let mut saved = 0;
    // SAFETY: input owns the console handle and saved is writable.
    if unsafe { GetConsoleMode(input.as_raw_handle(), &raw mut saved) } == 0 {
        return Err(io::Error::last_os_error());
    }
    set_mode(&input, saved & !ENABLE_ECHO_INPUT)?;
    Ok(scopeguard::guard(input, move |input| {
        if let Err(err) = set_mode(&input, saved) {
            log::error!("restoring console settings: {err}");
        }
    }))
}

fn set_mode(input: &std::fs::File, mode: u32) -> io::Result<()> {
    // SAFETY: input keeps the console handle open for the call.
    if unsafe { SetConsoleMode(input.as_raw_handle(), mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
