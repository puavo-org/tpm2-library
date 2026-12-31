// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, anyhow, ensure};
use std::{
    fmt,
    io::{self, IsTerminal, Read},
    process::{Command, Stdio},
    str::FromStr,
};
use zeroize::Zeroizing;

/// A program that writes one secret to standard output.
///
/// Parsing uses POSIX shell word quoting, without expansion or an implicit
/// shell. Keep secrets out of the arguments: other processes may see them.
pub struct SecretCommand(Zeroizing<Vec<String>>);

impl fmt::Debug for SecretCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl FromStr for SecretCommand {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let words = shlex::split(value).ok_or("invalid quoting in secret command")?;
        let words = Zeroizing::new(words);
        if words.first().is_none_or(String::is_empty) || value.contains('\0') {
            return Err("invalid secret command".into());
        }
        // Windows runs batch files through cmd.exe even with Command::new.
        #[cfg(windows)]
        if std::path::Path::new(&words[0])
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
        {
            return Err("secret command must not be a batch file".into());
        }
        Ok(Self(words))
    }
}

impl SecretCommand {
    /// Reads one line of helper output using the limits and encoding of [`read_secret`].
    /// The helper runs with null stdin and stderr and without `TPM2SH_AUTH`.
    ///
    /// # Errors
    /// Fails if the helper cannot run, exits unsuccessfully or writes invalid output.
    pub fn read(&self, limit: usize, hex: bool) -> Result<Zeroizing<Vec<u8>>> {
        let input = SecretInput { limit, hex };
        let mut child = Command::new(&self.0[0])
            .args(&self.0[1..])
            .env_remove("TPM2SH_AUTH")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .context("starting secret command")?;
        let result = child
            .stdout
            .take()
            .context("missing secret command output")
            .and_then(|stdout| input.read_stream(stdout));
        // Close the pipe and stop a producer that may still be writing.
        // Always wait, even if the command has already exited or kill fails.
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().context("waiting for secret command")?;
        let secret = result?;
        ensure!(status.success(), "secret command failed: {status}");
        Ok(secret)
    }
}

struct SecretInput {
    limit: usize,
    hex: bool,
}

impl SecretInput {
    fn read_stream(&self, mut reader: impl Read) -> Result<Zeroizing<Vec<u8>>> {
        let max = self
            .limit
            .checked_mul(if self.hex { 2 } else { 1 })
            .context("secret limit too large")?;
        // Leave room for CRLF and one byte to detect trailing output.
        let capacity = max.checked_add(3).context("secret limit too large")?;
        let mut line = Zeroizing::new(Vec::new());
        line.try_reserve_exact(capacity)?;
        line.resize(capacity, 0);
        let mut len = 0;
        loop {
            match reader.read(&mut line[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err).context("reading secret"),
            }
            // Do not wait for EOF once the producer has exceeded the limit.
            ensure!(
                len <= max || matches!(&line[max..len], b"\r" | b"\n" | b"\r\n"),
                "secret exceeds {} bytes",
                self.limit
            );
        }
        line.truncate(len);
        if line.ends_with(b"\n") {
            line.pop();
            if line.ends_with(b"\r") {
                line.pop();
            }
        }
        ensure!(
            !line.contains(&b'\n') && !line.contains(&b'\r'),
            "expected a single line of secret input"
        );
        self.decode(line)
    }

    fn prompt(&self, label: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.decode(Zeroizing::new(prompt_secret(label)?.as_bytes().to_vec()))
    }

    fn decode(&self, line: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
        let size = if self.hex { line.len() / 2 } else { line.len() };
        ensure!(size <= self.limit, "secret exceeds {} bytes", self.limit);
        ensure!(!line.is_empty(), "empty secret");
        let secret = if self.hex {
            let mut bytes = Zeroizing::new(vec![0; size]);
            hex::decode_to_slice(&line, &mut bytes)
                .map_err(|_| anyhow!("invalid hexadecimal secret"))?;
            bytes
        } else {
            line
        };
        ensure!(secret.iter().any(|&b| b != 0), "secret must be nonzero");
        Ok(secret)
    }
}

/// Prompts on the controlling terminal, regardless of standard input.
///
/// # Errors
/// Returns an error if echo cannot be disabled or the terminal cannot be read.
pub fn prompt_secret(label: &str) -> Result<Zeroizing<String>> {
    // rpassword 8 writes its label before configuring the terminal.
    let _guard = crate::terminal::hide_echo().context("disabling terminal echo")?;
    rpassword::prompt_password(label)
        .map(Zeroizing::new)
        .context("reading secret from terminal")
}

/// Reads a nonzero secret of at most `limit` bytes after optional hex decoding.
///
/// [`SecretCommand::read`] and redirected stdin require EOF after one line
/// with an optional LF or CRLF. Use `hex` to encode embedded line breaks.
/// Without a command, terminal stdin selects [`prompt_secret`]. Only this
/// mode prompts for confirmation if `confirm` is set.
///
/// # Errors
/// Returns an error on command or I/O failure, invalid input, or mismatched
/// confirmation. A failed command never falls back to stdin.
pub fn read_secret(
    command: Option<&SecretCommand>,
    prompt: &str,
    confirm: Option<&str>,
    limit: usize,
    hex: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(command) = command {
        return command.read(limit, hex);
    }
    let input = SecretInput { limit, hex };
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return input.read_stream(stdin.lock());
    }

    let secret = input.prompt(prompt)?;
    if let Some(label) = confirm {
        ensure!(input.prompt(label)? == secret, "secrets do not match");
    }
    Ok(secret)
}
