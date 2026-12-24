// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::key::Slot;
use anyhow::{Context, Result, bail, ensure};
use std::{fs::File, path::Path, process::Command};

pub struct Subkey {
    pub fingerprint: [u8; 20],
    pub created: [u8; 4],
    algorithm: u8,
    usage: String,
    parameters: Vec<Vec<u8>>,
}

// Ask GnuPG to interpret the certificate and binding signatures without
// importing anything or consulting the user's keyring.
pub fn read(path: &Path) -> Result<Vec<Subkey>> {
    let output = Command::new("gpg")
        .args([
            "--no-options",
            "--batch",
            "--no-autostart",
            "--no-keyring",
            "--with-colons",
            "--with-subkey-fingerprint",
            "--with-key-data",
            "--show-keys",
        ])
        .stdin(File::open(path).with_context(|| path.display().to_string())?)
        .output()
        .context("running gpg --show-keys")?;
    ensure!(
        output.status.success(),
        "gpg --show-keys: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listing = std::str::from_utf8(&output.stdout)?;
    let mut keys = Vec::new();
    let mut primary = false;
    let mut records = listing.lines().peekable();
    while let Some(line) = records.next() {
        let fields: Vec<_> = line.split(':').collect();
        match fields[0] {
            "sec" | "ssb" => bail!("export only the public certificate"),
            "pub" => {
                ensure!(!primary, "expected a single certificate");
                ensure!(usable(&fields), "unusable primary key");
                primary = true;
            }
            "sub" if primary && usable(&fields) => {
                let mut fingerprint = None;
                let mut parameters = Vec::new();
                while let Some(record) = records.next_if(|s| {
                    s.starts_with("fpr:") || s.starts_with("grp:") || s.starts_with("pkd:")
                }) {
                    let mut parts = record.split(':');
                    match parts.next() {
                        Some("fpr") => fingerprint = parts.nth(8),
                        Some("pkd") => {
                            parameters
                                .push(hex::decode(parts.nth(2).context("missing key data")?)?);
                        }
                        _ => (),
                    }
                }
                let mut bytes = [0; 20];
                hex::decode_to_slice(
                    fingerprint.context("missing subkey fingerprint")?,
                    &mut bytes,
                )
                .context("expected a version 4 subkey fingerprint")?;
                keys.push(Subkey {
                    fingerprint: bytes,
                    created: fields[5].parse::<u32>()?.to_be_bytes(),
                    algorithm: fields[3].parse()?,
                    usage: fields[11].to_owned(),
                    parameters,
                });
            }
            _ => (),
        }
    }
    ensure!(!keys.is_empty(), "no usable public subkeys");
    Ok(keys)
}

fn usable(fields: &[&str]) -> bool {
    fields.len() > 11 && !matches!(fields[1], "r" | "e" | "d" | "i") && !fields[11].contains('D')
}

pub fn find<'a>(
    keys: &'a [Subkey],
    slot: Slot,
    algorithm: u8,
    first: &[u8],
    second: &[u8],
) -> Result<&'a Subkey> {
    let usage = match slot {
        Slot::Sign => 's',
        Slot::Decrypt => 'e',
        Slot::Authenticate => 'a',
    };
    let mut matches = keys.iter().filter(|key| {
        key.algorithm == algorithm
            && key.usage.contains(usage)
            && matches!(&key.parameters[..], [a, b, ..] if a == first && b == second)
    });
    let key = matches
        .next()
        .context("no matching public subkey for this slot")?;
    ensure!(matches.next().is_none(), "ambiguous subkey match");
    Ok(key)
}
