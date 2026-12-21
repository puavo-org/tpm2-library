// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
mod linux {
    pub mod command {
        pub mod load;
    }
    pub mod daemon;
    pub mod service {
        pub mod storage;
    }
    pub mod serve;
}

#[cfg(unix)]
mod posix {
    pub mod io;
}

#[cfg(windows)]
mod windows {
    pub mod io;
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{command, daemon, serve, service};
#[cfg(unix)]
pub(crate) use posix::io;
#[cfg(windows)]
pub(crate) use windows::io;
