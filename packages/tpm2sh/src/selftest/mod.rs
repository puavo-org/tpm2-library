// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Model-based self-test on an isolated internal software TPM.
//!
//! Cases run seeded sequences of shell commands and compare their outcomes
//! with a model of key files, loaded objects and PCR 16. Changes are rolled
//! back after each case, including on panic.

#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]

mod model;
mod rollback;

use self::{
    model::{Case, handle_rows},
    rollback::{Journal, RollbackScope, Snapshot},
};
use crate::{TEARDOWN, cli::TopLevel, error::device_err, run_task, service::Service};
use anyhow::{Context, Result, anyhow, ensure};
use argh::FromArgs;
use std::{
    io::Write,
    num::NonZeroU32,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    time::Instant,
};
use tpm2_device::TpmDevice;
use tpm2_protocol::{
    data::TpmSu,
    frame::{TpmStartupCommand, TpmStartupResponse},
};
use tpm2_service::in_process::InProcess;

/// The PCR extended by the model and reset by the rollback.
const PCR: u32 = 16;
const PARENT: &str = "81000042";
/// The template of the storage parent.
const TEMPLATE: &str = "ecc-nist-p256:sha256";

/// Test the internal software TPM.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "selftest", help_triggers("-h", "--help", "help"))]
pub struct Selftest {
    /// decimal or 0x-prefixed hex seed (default: random)
    #[argh(option, from_str_fn(parse_seed))]
    seed: Option<u64>,

    /// number of cases (default: 8)
    #[argh(option)]
    cases: Option<NonZeroU32>,

    /// steps per case (default: 16)
    #[argh(option)]
    steps: Option<NonZeroU32>,
}

fn parse_seed(value: &str) -> Result<u64, String> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(|| value.parse(), |hex| u64::from_str_radix(hex, 16))
        .map_err(|error| error.to_string())
}

/// Runs `f`, and converts a panic in the code under test to an error so that
/// the rollback still runs.
pub(crate) fn catch_panic<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("unknown payload");
        Err(anyhow!("panicked: {message}"))
    })
}

/// Runs shell commands in-process against the internal software TPM.
pub(crate) struct Shell<'a> {
    device: &'a mut TpmDevice,
    cache: Option<PathBuf>,
    trace: Vec<String>,
}

impl<'a> Shell<'a> {
    fn new(device: &'a mut TpmDevice) -> Self {
        Self {
            device,
            cache: None,
            trace: Vec::new(),
        }
    }

    /// Runs a command, and records it with its outcome to the trace.
    fn command(&mut self, args: &[&str]) -> Result<String> {
        let result = catch_panic(|| self.dispatch(args));
        let line = args.join(" ");
        self.trace.push(match &result {
            Ok(output) => format!("tpm2sh {line}: {}", output.trim_end().replace('\n', " | ")),
            Err(error) => format!("tpm2sh {line}: error: {error:#}"),
        });
        result
    }

    fn dispatch(&mut self, args: &[&str]) -> Result<String> {
        let cli =
            TopLevel::from_args(&["tpm2sh"], args).map_err(|exit| anyhow!("{}", exit.output))?;
        let command = cli.command.as_ref().context("missing command")?;
        let task = command.validated_task(&cli.auth)?;
        let mut output = Vec::new();
        run_task(
            task,
            Some(self.device),
            self.cache.as_deref(),
            cli.auth
                .iter()
                .map(crate::command::common::HandleAuth::resolve)
                .collect::<Result<_>>()?,
            &mut output,
            false,
        )?;
        Ok(String::from_utf8(output)?)
    }
}

enum Outcome {
    Passed,
    Failed(anyhow::Error),
    Interrupted,
}

/// Totals of a run.
#[derive(Default)]
struct Summary {
    passed: u32,
    failed: u32,
    interrupted: bool,
}

impl Selftest {
    /// Runs the self-test on a fresh internal software TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if a case fails, the run is interrupted, or the
    /// rollback does not restore the device.
    pub(crate) fn run(&self) -> Result<()> {
        let seed = if let Some(seed) = self.seed {
            seed
        } else {
            let mut bytes = [0; 8];
            openssl::rand::rand_bytes(&mut bytes)?;
            u64::from_ne_bytes(bytes)
        };

        let mut device = TpmDevice::new(Box::new(InProcess::new(Service::selftest()?)));
        let startup = TpmStartupCommand {
            handles: [],
            startup_type: TpmSu::Clear,
        };
        device
            .transmit(&startup, &[])
            .map_err(device_err)?
            .unmarshal::<TpmStartupResponse>()?;
        let dir = tempfile::tempdir()?;
        let mut out = std::io::stdout().lock();

        writeln!(out, "device: in-process software TPM")?;
        writeln!(out, "seed: {seed:#018x}")?;

        let baseline = Snapshot::take(&mut device)?;
        let mut journal = Journal::default();
        let result = catch_panic(|| {
            self.execute(
                &mut out,
                &mut device,
                dir.path(),
                seed,
                &baseline,
                &mut journal,
            )
        });
        let rollback = journal.rollback(&mut device, RollbackScope::Full(&baseline));

        match &rollback {
            Ok(()) => writeln!(out, "rollback: ok")?,
            Err(error) => writeln!(out, "rollback: FAILED: {error:#}")?,
        }

        let summary = result?;
        rollback?;
        writeln!(
            out,
            "tpm2sh selftest: {} passed, {} failed",
            summary.passed, summary.failed
        )?;
        ensure!(!summary.interrupted, "interrupted");
        ensure!(summary.failed == 0, "{} cases failed", summary.failed);
        Ok(())
    }

    fn execute(
        &self,
        out: &mut dyn Write,
        device: &mut TpmDevice,
        dir: &Path,
        seed: u64,
        baseline: &Snapshot,
        journal: &mut Journal,
    ) -> Result<Summary> {
        let mut shell = Shell::new(device);
        ensure!(baseline.pcr_is_reset(), "PCR {PCR} not reset at startup");
        writeln!(out, "parent: {PARENT}")?;

        let primary = model::transient_handle(&shell.command(&[
            "create-primary",
            "--no-password",
            TEMPLATE,
        ])?)?;
        let evicted = shell.command(&["evict", &primary, PARENT]);
        journal.adopt_persistent(shell.device, baseline)?;
        evicted?;
        let deleted = shell.command(&["delete", &primary])?;
        ensure!(
            deleted == format!("{primary}\n"),
            "transient {primary} was not deleted: {deleted:?}"
        );

        let start = Snapshot::take(shell.device)?;
        let physical = handle_rows(&shell.command(&["read"])?);
        let mut summary = Summary::default();
        let cases = self.cases.map_or(8, NonZeroU32::get);
        let steps = self.steps.map_or(16, NonZeroU32::get);

        for index in 0..cases {
            if TEARDOWN.requested() {
                summary.interrupted = true;
                break;
            }

            let case_seed = seed.wrapping_add(u64::from(index));
            let case_dir = dir.join(format!("case-{index}"));
            std::fs::create_dir(&case_dir)?;
            let started = Instant::now();
            let report = Case::run(
                &physical,
                Shell::new(device),
                &case_dir,
                case_seed,
                steps,
                journal,
            );
            let rollback = journal.rollback(device, RollbackScope::Case(&start));
            std::fs::remove_dir_all(&case_dir)?;

            let mode = if report.cached { "cached" } else { "direct" };
            let number = index.saturating_add(1);
            let verdict = match &report.outcome {
                Outcome::Passed => "passed",
                Outcome::Failed(_) => "failed",
                Outcome::Interrupted => "interrupted",
            };
            writeln!(
                out,
                "case {number}/{cases}: {mode} {verdict} after {} steps in {:.1}s",
                report.steps,
                started.elapsed().as_secs_f64()
            )?;

            match &report.outcome {
                Outcome::Failed(failure) => {
                    summary.failed = summary.failed.saturating_add(1);
                    writeln!(out, "  reason: {failure:#}")?;
                    writeln!(out, "  trace:")?;
                    for line in &report.trace {
                        writeln!(out, "    {line}")?;
                    }
                    writeln!(
                        out,
                        "  replay: tpm2sh selftest --seed {case_seed:#018x} --cases 1 --steps {steps}"
                    )?;
                }
                Outcome::Interrupted => summary.interrupted = true,
                Outcome::Passed => summary.passed = summary.passed.saturating_add(1),
            }

            rollback.with_context(|| format!("case {number} rollback"))?;
            if summary.interrupted {
                break;
            }
        }

        Ok(summary)
    }
}
