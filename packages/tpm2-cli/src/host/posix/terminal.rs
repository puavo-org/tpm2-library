// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
use std::{fs::File, io};

pub(crate) fn hide_echo() -> io::Result<impl Drop> {
    let input = File::open("/dev/tty")?;
    let saved = tcgetattr(&input)?;
    let mut mode = saved.clone();
    mode.local_modes &= !(LocalModes::ECHO | LocalModes::ECHONL);
    tcsetattr(&input, OptionalActions::Now, &mode)?;
    Ok(scopeguard::guard(input, move |input| {
        if let Err(err) = tcsetattr(input, OptionalActions::Now, &saved) {
            log::error!("restoring terminal settings: {err}");
        }
    }))
}
