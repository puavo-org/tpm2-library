// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#![deny(clippy::all, clippy::pedantic)]

#[cfg(any(unix, windows))]
pub mod fido2;
