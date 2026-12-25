// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use anyhow::{Context, Result, bail, ensure};
use hex::FromHex;
use std::{fmt, str::FromStr};
use strum::{Display, EnumString};
use tpm2_protocol::{
    basic::TpmHandle,
    data::{TpmHt, TpmRh},
};

/// Parse a single handle, never a deletion pattern.
pub(crate) fn parse_handle(input: &str) -> Result<TpmHandle> {
    let bytes = <[u8; 4]>::from_hex(input).context("expected 8 hex digits")?;
    Ok(TpmHandle::new(u32::from_be_bytes(bytes)))
}

/// Returns the hierarchy whose persistent handle range contains `handle`.
pub(crate) fn persistent_hierarchy(handle: TpmHandle) -> Option<TpmRh> {
    match handle.value() {
        0x8100_0000..=0x817f_ffff => Some(TpmRh::Owner),
        0x8180_0000..=0x81ff_ffff => Some(TpmRh::Platform),
        _ => None,
    }
}

/// Parses a concrete handle whose type is one of `types`.
fn parse_typed(input: &str, types: &[TpmHt], expected: &str) -> Result<TpmHandle> {
    let handle = parse_handle(input)?;
    ensure!(
        TpmHt::from_handle(handle.value()).is_some_and(|ht| types.contains(&ht)),
        "expected {expected}"
    );
    Ok(handle)
}

macro_rules! typed_handle {
    ($(#[$meta:meta])* $name:ident, [$($ht:ident),+], $expected:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) struct $name(TpmHandle);

        impl FromStr for $name {
            type Err = anyhow::Error;

            fn from_str(input: &str) -> anyhow::Result<Self> {
                parse_typed(input, &[$(TpmHt::$ht),+], $expected).map(Self)
            }
        }

        impl From<$name> for TpmHandle {
            fn from(handle: $name) -> Self {
                handle.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:08x}", self.0.value())
            }
        }
    };
}

typed_handle!(
    /// A transient or persistent object handle.
    ObjectHandle,
    [Transient, Persistent],
    "a transient or persistent object handle"
);

typed_handle!(
    /// A transient object handle.
    TransientHandle,
    [Transient],
    "a transient handle"
);

typed_handle!(
    /// A persistent object handle.
    PersistentHandle,
    [Persistent],
    "a persistent handle"
);

typed_handle!(NvIndex, [NvIndex], "an NV index");

#[derive(Debug, Clone, Copy)]
pub(crate) enum ReadHandle {
    Object(ObjectHandle),
    Nv(NvIndex),
}

impl FromStr for ReadHandle {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let handle = parse_handle(input)?;
        match TpmHt::from_handle(handle.value()) {
            Some(TpmHt::Transient | TpmHt::Persistent) => Ok(Self::Object(ObjectHandle(handle))),
            Some(TpmHt::NvIndex) => Ok(Self::Nv(NvIndex(handle))),
            _ => bail!("expected an object handle or NV index"),
        }
    }
}

/// A named TPM hierarchy accepted on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
pub(crate) enum NamedHierarchy {
    Owner,
    Platform,
    Endorsement,
    Null,
    Lockout,
}

impl NamedHierarchy {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Platform => "platform",
            Self::Endorsement => "endorsement",
            Self::Null => "null",
            Self::Lockout => "lockout",
        }
    }
}

impl From<NamedHierarchy> for TpmRh {
    fn from(hierarchy: NamedHierarchy) -> Self {
        match hierarchy {
            NamedHierarchy::Owner => Self::Owner,
            NamedHierarchy::Platform => Self::Platform,
            NamedHierarchy::Endorsement => Self::Endorsement,
            NamedHierarchy::Null => Self::Null,
            NamedHierarchy::Lockout => Self::Lockout,
        }
    }
}

impl TryFrom<TpmRh> for NamedHierarchy {
    type Error = ();

    fn try_from(hierarchy: TpmRh) -> Result<Self, Self::Error> {
        match hierarchy {
            TpmRh::Owner => Ok(Self::Owner),
            TpmRh::Platform => Ok(Self::Platform),
            TpmRh::Endorsement => Ok(Self::Endorsement),
            TpmRh::Null => Ok(Self::Null),
            TpmRh::Lockout => Ok(Self::Lockout),
            _ => Err(()),
        }
    }
}

/// The parent of an object stored in a `TPMKey` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parent {
    /// The TCG H-2 storage primary of the owner, endorsement or platform
    /// hierarchy, recreated on demand.
    Hierarchy(TpmRh),
    /// A loaded transient or persistent object.
    Object(ObjectHandle),
}

impl Parent {
    /// Returns the handle recorded as the parent in a `TPMKey` file.
    #[must_use]
    pub(crate) fn handle(self) -> TpmHandle {
        match self {
            Self::Hierarchy(rh) => TpmHandle::new(rh.value()),
            Self::Object(handle) => handle.into(),
        }
    }
}

impl FromStr for Parent {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> anyhow::Result<Self> {
        let rh = if let Ok(hierarchy) = input.parse::<NamedHierarchy>() {
            TpmRh::from(hierarchy)
        } else {
            let handle = parse_handle(input)?;
            if matches!(
                TpmHt::from_handle(handle.value()),
                Some(TpmHt::Transient | TpmHt::Persistent)
            ) {
                return Ok(Self::Object(ObjectHandle(handle)));
            }
            TpmRh::try_from(handle.value()).map_err(|_| {
                anyhow::anyhow!(
                    "expected owner, endorsement, platform, or a transient or persistent handle"
                )
            })?
        };
        match rh {
            TpmRh::Owner | TpmRh::Endorsement | TpmRh::Platform => Ok(Self::Hierarchy(rh)),
            _ => anyhow::bail!(
                "expected owner, endorsement, platform, or a transient or persistent handle"
            ),
        }
    }
}

/// A deletion pattern. Each `?` matches one digit and `*` fills the gap.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HandlePattern {
    mask: u32,
    value: u32,
}

impl HandlePattern {
    pub(crate) fn matches(self, handle: u32) -> bool {
        handle & self.mask == self.value
    }
}

impl FromStr for HandlePattern {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let mut pattern = Self { mask: 0, value: 0 };
        let (prefix, suffix) = if let Some((prefix, suffix)) = input.split_once('*') {
            ensure!(!suffix.contains('*'), "only one * is allowed");
            ensure!(prefix.len() + suffix.len() <= 8, "handle pattern too long");
            (prefix, suffix)
        } else {
            ensure!(input.len() == 8, "expected 8 hex digits or a pattern");
            (input, "")
        };
        for (start, part) in [(0, prefix), (8 - suffix.len(), suffix)] {
            for (i, c) in part.char_indices() {
                if c == '?' {
                    continue;
                }
                let Some(digit) = c.to_digit(16) else {
                    bail!("invalid handle character: {c}");
                };
                let shift = (7 - start - i) * 4;
                pattern.mask |= 0xf << shift;
                pattern.value |= digit << shift;
            }
        }
        Ok(pattern)
    }
}
