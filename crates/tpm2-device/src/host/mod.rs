// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(unix)]
pub mod posix {
    pub mod transport;
}

#[cfg(windows)]
pub mod windows {
    pub mod transport;
}
