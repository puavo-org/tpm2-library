// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The model of key files, loaded objects and PCR 16.

use super::{Outcome, PARENT, PCR, Shell, catch_panic, rollback::Journal};
use crate::{TEARDOWN, command::HandleClass, handle::TransientHandle};
use anyhow::{Context, Result, anyhow, ensure};
use rand::{RngExt, SeedableRng, rngs::Xoshiro256PlusPlus, seq::IndexedRandom};
use std::{io::Write, path::Path, rc::Rc};
use tpm2_protocol::data::TpmPt;

/// The policy of sealed objects bound to the PCR.
const POLICY: &str = "pcr(sha256:16)";
/// The owner hierarchy as a `TPMKey` parent.
const OWNER: &str = "40000001";

/// A persistent or transient object listed by `read`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Row {
    handle: String,
    class: HandleClass,
    details: String,
}

/// Parses the persistent and transient objects from a `read` listing.
pub(super) fn handle_rows(output: &str) -> Vec<Row> {
    let mut rows: Vec<Row> = output
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let handle = words.next()?;
            let class = match words.next()? {
                "persistent" => HandleClass::Persistent,
                "transient" => HandleClass::Transient,
                _ => return None,
            };
            Some(Row {
                handle: handle.to_owned(),
                class,
                details: words.collect::<Vec<_>>().join(" "),
            })
        })
        .collect();
    rows.sort();
    rows
}

/// Validates a transient handle printed by a command.
pub(super) fn transient_handle(output: &str) -> Result<String> {
    let handle = output
        .strip_suffix('\n')
        .context("missing handle terminator")?;
    ensure!(
        handle.parse::<TransientHandle>().is_ok(),
        "invalid transient handle: {handle}"
    );
    Ok(handle.to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parent {
    Persistent,
    Owner,
}

impl Parent {
    fn handle(self) -> &'static str {
        match self {
            Self::Persistent => PARENT,
            Self::Owner => OWNER,
        }
    }
}

struct Secret {
    data: Vec<u8>,
    password: Option<Vec<u8>>,
    /// The PCR epoch of a policy-bound object.
    policy: Option<u32>,
    parent: Parent,
}

impl Secret {
    /// Returns `true` if the object accepts its `authValue` (`userWithAuth`).
    fn user_with_auth(&self) -> bool {
        self.password.is_some() || self.policy.is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    ExtendPcr,
    ReplaceFile,
    LoadOrDelete,
}

/// The outcome of a case.
pub(super) struct Report {
    pub(super) cached: bool,
    pub(super) steps: u32,
    pub(super) outcome: Outcome,
    pub(super) trace: Vec<String>,
}

/// A sequence of steps with its model.
///
/// Replacing a key file does not replace an already loaded object. Neither
/// the key files nor the cache are an oracle: they are modelled separately.
pub(super) struct Case<'a> {
    physical: &'a [Row],
    shell: Shell<'a>,
    journal: &'a mut Journal,
    dir: &'a Path,
    rng: Xoshiro256PlusPlus,
    files: [Option<Rc<Secret>>; 2],
    loaded: [Option<(String, Rc<Secret>)>; 2],
    pcr_epoch: u32,
    baseline: Vec<Row>,
}

impl<'a> Case<'a> {
    /// Runs a case. A cached case uses a fresh vTPM cache in `dir`.
    pub(super) fn run(
        physical: &'a [Row],
        mut shell: Shell<'a>,
        dir: &'a Path,
        seed: u64,
        steps: u32,
        journal: &'a mut Journal,
    ) -> Report {
        let mut rng = Xoshiro256PlusPlus::seed_from_u64(seed);
        let cached = rng.random::<bool>();
        shell.cache = cached.then(|| dir.join("cache"));
        let mut case = Case {
            physical,
            shell,
            journal,
            dir,
            rng,
            files: [None, None],
            loaded: [None, None],
            pcr_epoch: 0,
            baseline: Vec::new(),
        };
        let mut done = 0;
        let outcome =
            catch_panic(|| case.execute(steps, &mut done)).unwrap_or_else(Outcome::Failed);
        Report {
            cached,
            steps: done,
            outcome,
            trace: case.shell.trace,
        }
    }

    fn execute(&mut self, steps: u32, done: &mut u32) -> Result<Outcome> {
        let slots = self
            .shell
            .device
            .fetch_tpm_property(TpmPt::HrTransientAvail)
            .map_err(crate::error::device_err)?;
        ensure!(
            slots == 3,
            "expected three free transient slots, got {slots}"
        );
        self.baseline = handle_rows(&self.shell.command(&["read"])?);
        self.check()?;

        for _ in 0..steps {
            if TEARDOWN.requested() {
                return Ok(Outcome::Interrupted);
            }
            self.step()?;
            *done = done.saturating_add(1);
        }
        Ok(Outcome::Passed)
    }

    fn step(&mut self) -> Result<()> {
        let rules = [Rule::ReplaceFile, Rule::LoadOrDelete, Rule::ExtendPcr];
        let rule = *rules.choose(&mut self.rng).context("no rules")?;
        self.shell.trace.push(format!("# {rule:?}"));
        match rule {
            Rule::ExtendPcr => self.extend_pcr()?,
            Rule::ReplaceFile => {
                let slot = self.slot();
                self.store(slot)?;
            }
            Rule::LoadOrDelete => self.load_or_delete()?,
        }
        self.check()
    }

    fn slot(&mut self) -> usize {
        usize::from(self.rng.random::<bool>())
    }

    fn bytes(&mut self, min: usize, max: usize) -> Vec<u8> {
        let mut bytes = vec![0; self.rng.random_range(min..=max)];
        self.rng.fill(bytes.as_mut_slice());
        bytes
    }

    fn password(&mut self) -> Option<Vec<u8>> {
        let mut bytes = match self.rng.random_range(0..4_u8) {
            0 => return None,
            1 => self.bytes(20, 20),
            2 => {
                let len = self.rng.random_range(1..=16);
                (0..len)
                    .map(|_| self.rng.random_range(0x21..=0x7e))
                    .collect()
            }
            _ => self.bytes(1, 16),
        };
        if bytes.iter().all(|&b| b == 0) {
            *bytes.first_mut()? = 1;
        }
        Some(bytes)
    }

    fn path(&self, slot: usize) -> Result<String> {
        self.dir
            .join(format!("sealed-{slot}"))
            .to_str()
            .map(str::to_owned)
            .context("non-UTF-8 path")
    }

    fn extend_pcr(&mut self) -> Result<()> {
        let event = self.bytes(1, 32);
        let path = self.dir.join("event");
        std::fs::write(&path, &event)?;
        let path = path.to_str().context("non-UTF-8 path")?;
        self.journal.pcr();
        let output = self
            .shell
            .command(&["pcr-event", &PCR.to_string(), "-I", path])?;
        let expected = format!("sha256:{PCR}:{}", hex::encode(openssl::sha::sha256(&event)));
        ensure!(
            output.trim_end().split('+').any(|bank| bank == expected),
            "pcr-event did not report {expected}"
        );
        self.pcr_epoch = self.pcr_epoch.saturating_add(1);
        Ok(())
    }

    fn store(&mut self, slot: usize) -> Result<()> {
        let policy = self.rng.random::<bool>();
        let parent = if self.rng.random::<bool>() {
            Parent::Owner
        } else {
            Parent::Persistent
        };
        let secret = Secret {
            data: self.bytes(1, 64),
            password: self.password(),
            policy: policy.then_some(self.pcr_epoch),
            parent,
        };
        let path = self.path(slot)?;
        let data = hex::encode(&secret.data);
        let mut password;
        let helper;
        let mut args = vec![
            "seal",
            parent.handle(),
            "sha256",
            "--data",
            &data,
            "-O",
            &path,
        ];
        if let Some(bytes) = &secret.password {
            password = tempfile::NamedTempFile::new_in("/tmp")?;
            password.write_all(hex::encode(bytes).as_bytes())?;
            helper = format!("/bin/cat {}", password.path().display());
            args.extend(["--password-cmd", &helper, "--password-format", "hex"]);
            if policy {
                args.extend(["--policy-mode", "or-password"]);
            }
        } else if !policy {
            args.push("--no-password");
        }
        if policy {
            args.extend(["--policy", POLICY]);
        }

        let result = self.shell.command(&args);
        if parent == Parent::Owner
            && self.shell.cache.is_none()
            && self.loaded.iter().all(Option::is_some)
        {
            let error = result.err().context("seal exceeded the transient limit")?;
            ensure!(
                format!("{error:#}").contains("TPM_RC_OBJECT_MEMORY"),
                "seal with one free slot: {error:#}"
            );
            return Ok(());
        }
        result.context("seal")?;
        *self.files.get_mut(slot).context("invalid slot")? = Some(Rc::new(secret));
        Ok(())
    }

    fn load_or_delete(&mut self) -> Result<()> {
        let slot = self.slot();
        if let Some((handle, _)) = self.loaded.get_mut(slot).context("invalid slot")?.take() {
            let output = self.shell.command(&["delete", &handle])?;
            ensure!(
                output == format!("{handle}\n"),
                "delete {handle} printed {output:?}"
            );
            return Ok(());
        }

        let file = self.slot();
        if self.files.get(file).context("invalid slot")?.is_none() {
            self.store(file)?;
        }
        let secret = self
            .files
            .get(file)
            .and_then(Option::as_ref)
            .context("missing secret")?;
        let path = self.path(file)?;
        let output = self
            .shell
            .command(&["load", secret.parent.handle(), "-I", &path])
            .context("load")?;
        let handle = transient_handle(&output)?;
        ensure!(
            self.loaded
                .iter()
                .flatten()
                .all(|(other, _)| *other != handle),
            "load reused {handle}"
        );
        *self.loaded.get_mut(slot).context("invalid slot")? = Some((handle, Rc::clone(secret)));
        Ok(())
    }

    fn check(&mut self) -> Result<()> {
        self.check_handles()?;
        self.check_secrets()
    }

    fn check_handles(&mut self) -> Result<()> {
        let mut expected = self.baseline.clone();
        for (handle, secret) in self.loaded.iter().flatten() {
            let details = if self.shell.cache.is_some() {
                let parent = match secret.parent {
                    Parent::Persistent => PARENT,
                    Parent::Owner => "owner",
                };
                format!("{parent}:keyedhash-null:sha256")
            } else {
                "keyedhash-null:sha256".to_owned()
            };
            expected.push(Row {
                handle: handle.clone(),
                class: HandleClass::Transient,
                details,
            });
        }
        expected.sort();

        let rows = handle_rows(&self.shell.command(&["read"])?);
        ensure!(
            rows == expected,
            "read listed {rows:?}, expected {expected:?}"
        );

        if self.shell.cache.is_some() {
            let physical = handle_rows(&self.shell.command(&["read", "--no-cache"])?);
            ensure!(
                physical == self.physical,
                "read --no-cache listed {physical:?}, expected {:?}",
                self.physical
            );
        }
        Ok(())
    }

    fn check_secrets(&mut self) -> Result<()> {
        let expected_data = |secret: &Secret| format!("{}\n", hex::encode(&secret.data));

        for (handle, secret) in self.loaded.iter().flatten() {
            if secret.user_with_auth() {
                let password = hex::encode(secret.password.as_deref().unwrap_or_default());
                let mut file = tempfile::NamedTempFile::new_in("/tmp")?;
                let auth = format!("{handle}:hex=/bin/cat {}", file.path().display());
                let data = if password.is_empty() {
                    self.shell.command(&["unseal", handle])?
                } else {
                    file.write_all(password.as_bytes())?;
                    self.shell.command(&["-A", &auth, "unseal", handle])?
                };
                ensure!(
                    data == expected_data(secret),
                    "unseal {handle} returned {data:?}"
                );

                // A nonzero byte gives a different value even after the TPM
                // strips trailing zeros.
                file.write_all(b"01")?;
                match self.shell.command(&["-A", &auth, "unseal", handle]) {
                    Ok(_) => return Err(anyhow!("unseal {handle} accepted a wrong password")),
                    Err(error) => ensure!(
                        format!("{error:#}").contains("TPM_RC_BAD_AUTH"),
                        "unseal {handle} with a wrong password: {error:#}"
                    ),
                }
            }

            // Only the cache holds the policy of a loaded object.
            if let (Some(epoch), Some(_)) = (secret.policy, &self.shell.cache) {
                let result = self.shell.command(&["unseal", handle]);
                if epoch == self.pcr_epoch {
                    let data = result?;
                    ensure!(
                        data == expected_data(secret),
                        "policy unseal {handle} returned {data:?}"
                    );
                } else {
                    match result {
                        Ok(_) => {
                            return Err(anyhow!("unseal {handle} ignored a stale PCR policy"));
                        }
                        Err(error) => {
                            let message = format!("{error:#}");
                            ensure!(
                                message.contains("TPM_RC_VALUE") || message == "policy denied",
                                "policy unseal {handle}: {message}"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
