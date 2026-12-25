// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
mod linux {
    pub mod command {
        pub mod load;
    }
    pub mod daemon;
}

#[cfg(unix)]
mod posix {
    pub mod io;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub mod storage;
}

#[cfg(windows)]
mod windows {
    pub mod io;
    pub mod pipe;
    pub mod storage;
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod serve;

#[cfg(target_os = "linux")]
pub(crate) use linux::{command, daemon};
#[cfg(unix)]
pub(crate) use posix::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use posix::storage;
#[cfg(windows)]
pub(crate) use windows::{io, pipe, storage};
