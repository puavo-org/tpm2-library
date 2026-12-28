// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

extern crate std;

#[cfg(feature = "qemu")]
pub mod qemu;
#[cfg(all(target_os = "linux", feature = "vtpm-proxy"))]
pub mod vtpm_proxy;

use core::sync::atomic::{AtomicBool, Ordering};
use rustix::event::{PollFd, Timespec, poll};
use std::io;

fn wait(fds: &mut [PollFd<'_>], shutdown: &AtomicBool) -> io::Result<bool> {
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 250_000_000,
    };
    while !shutdown.load(Ordering::Relaxed) {
        match poll(fds, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => (),
            Ok(_) => return Ok(!shutdown.load(Ordering::Relaxed)),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}
