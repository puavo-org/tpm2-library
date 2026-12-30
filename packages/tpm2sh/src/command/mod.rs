// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

#![allow(clippy::doc_markdown)]

pub mod algorithm;
pub mod common;
pub mod create;
pub mod create_primary;
mod credential;
pub mod delete;
mod ek;
pub mod evict;
pub mod extend;
pub mod import;
pub mod load;
pub mod pcr_event;
mod pin;
mod policy;
mod quote;
pub mod random;
pub mod read;
pub mod reset_lock;
pub mod return_code;
pub mod seal;
pub mod sign;
mod terminal;
pub mod unseal;
mod verify;
mod wrap;

pub use algorithm::*;
pub use common::*;
pub use create::*;
pub use create_primary::*;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) use credential::AttestationKey;
pub use credential::{Activate, Challenge, Enroll};
pub use delete::*;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) use ek::{ECC_EK_CERT, EndorsementKey, RSA_EK_CERT};
pub use evict::*;
pub use extend::*;
pub use import::*;
pub use load::*;
pub use pcr_event::*;
pub use pin::Pin;
pub use quote::Quote;
pub use random::*;
pub use read::*;
pub use reset_lock::*;
pub use return_code::*;
pub use seal::*;
pub use sign::*;
pub use unseal::*;
pub use verify::Verify;

use anyhow::Result;
use std::io::Write;

use tabled::{
    Table, Tabled,
    settings::{Color, Modify, Padding, Style, object::Rows},
};

/// Creates, styles, and prints a table from a vector of `Tabled` items.
///
/// # Errors
///
/// Returns an error if writing to the writer fails.
pub fn print_table<T>(items: &[T], writer: &mut dyn Write, is_tty: bool) -> Result<()>
where
    T: Tabled,
{
    if items.is_empty() {
        return Ok(());
    }

    let mut table = Table::new(items);

    table.with(Style::blank()).with(Padding::new(0, 2, 0, 0));

    if is_tty {
        table.with(Modify::new(Rows::first()).with(Color::BOLD));
    }

    writeln!(writer, "{table}")?;
    Ok(())
}
