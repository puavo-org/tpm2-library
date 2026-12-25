// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Present `TPMKey` files to a local virtual PC/SC reader.

#![deny(clippy::all, clippy::pedantic)]

mod card;
mod certificate;
mod key;

use anyhow::{Context, Result, ensure};
use argh::FromArgs;
use card::Card;
use key::Key;
use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    path::PathBuf,
    process::ExitCode,
    sync::atomic::Ordering,
    time::Duration,
};
use tpm2_cli::TEARDOWN;
use tpm2_device::TpmDevice;
use zeroize::{Zeroize, Zeroizing};

/// Present up to three loadable `TPMKey` files as a virtual smartcard.
#[derive(FromArgs)]
#[argh(
    usage = "[options] <certificate> <key>... | -V",
    help_triggers("-h", "--help", "help")
)]
struct Options {
    /// exported public certificate (binary or ASCII armor), then one to
    /// three key files
    #[argh(positional, arg_name = "file")]
    files: Vec<PathBuf>,
    /// local vpcd port (experimental; default: 35963)
    #[argh(option, default = "35963")]
    port: u16,
    #[cfg(unix)]
    /// device path (default: `TPM2CD_DEVICE` or /dev/tpmrm0 on Linux)
    #[argh(option, short = 'd')]
    device: Option<PathBuf>,
    /// print version
    #[argh(switch, short = 'V')]
    version: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => tpm2_cli::report_error(&err),
    }
}

fn run() -> Result<()> {
    let opts: Options = tpm2_cli::parse_cli();
    if opts.version {
        println!("tpm2cd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    tpm2_cli::check_backend()?;
    tpm2_cli::log_builder().try_init()?;
    tpm2_cli::handle_signals()?;
    let [certificate, paths @ ..] = opts.files.as_slice() else {
        return Err(tpm2_cli::UsageError("specify the certificate and the TPMKeys").into());
    };
    ensure!(
        (1..=3).contains(&paths.len()),
        tpm2_cli::UsageError("specify one to three TPMKeys")
    );
    let certificate = certificate::read(certificate)?;
    let mut keys: [Option<Key>; 3] = Default::default();
    for path in paths {
        let key = Key::read(path, &certificate).with_context(|| path.display().to_string())?;
        let slot = key.slot;
        ensure!(
            keys[slot as usize].replace(key).is_none(),
            "{}: more than one {slot} key",
            path.display()
        );
    }
    #[cfg(unix)]
    let transport = {
        let path = tpm2_cli::device_path(opts.device, "TPM2CD_DEVICE")
            .context("specify --device or TPM2CD_DEVICE")?;
        tpm2_cli::open_transport(&path).with_context(|| path.display().to_string())?
    };
    #[cfg(windows)]
    let transport = tpm2_device::TpmTbsDevice::open()?;
    let mut card = Card::new(keys, TpmDevice::new(Box::new(transport)))?;
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, opts.port);
    let stream =
        TcpStream::connect(address).with_context(|| format!("connecting to vpcd on {address}"))?;
    log::info!("connected to vpcd on {address}");
    serve(stream, &mut card)
}

fn serve(mut stream: TcpStream, card: &mut Card) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    let mut frame = Zeroizing::new(Vec::new());
    while !TEARDOWN.load(Ordering::Relaxed) {
        card.expire();
        let mut size = [0; 2];
        match stream.read(&mut size[..1]) {
            Ok(0) => break,
            Ok(_) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        }
        stream.read_exact(&mut size[1..])?;
        frame.resize(usize::from(u16::from_be_bytes(size)), 0);
        stream.read_exact(&mut frame)?;
        match frame.as_slice() {
            [0..=2] => card.reset(),
            // Direct convention, T=1, no historical bytes.
            [4] => write_frame(&mut stream, &[0x3b, 0x80, 0x01, 0x81])?,
            [..] if frame.len() >= 4 => {
                let reply = card.exchange(&frame);
                frame.zeroize();
                write_frame(&mut stream, reply.as_bytes())?;
                continue;
            }
            _ => anyhow::bail!("invalid vpcd frame"),
        }
        frame.zeroize();
    }
    Ok(())
}

fn write_frame(stream: &mut TcpStream, reply: &[u8]) -> Result<()> {
    stream.write_all(&u16::try_from(reply.len())?.to_be_bytes())?;
    stream.write_all(reply)?;
    Ok(())
}
