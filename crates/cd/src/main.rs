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
use key::{Key, Slot};
use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpStream},
    path::PathBuf,
    sync::atomic::Ordering,
    time::Duration,
};
use tpm2_cli::TEARDOWN;
use tpm2_device::TpmDevice;
use zeroize::Zeroizing;

/// Present up to three TPM keys as a virtual smartcard.
#[derive(FromArgs)]
#[argh(help_triggers("-h", "--help", "help"))]
struct Options {
    /// signing key (OPENPGP.1)
    #[argh(option, arg_name = "file")]
    sign: Option<PathBuf>,
    /// decryption key (OPENPGP.2)
    #[argh(option, arg_name = "file")]
    decrypt: Option<PathBuf>,
    /// authentication key (OPENPGP.3)
    #[argh(option, arg_name = "file")]
    authenticate: Option<PathBuf>,
    /// exported public certificate (required; binary or ASCII armor)
    #[argh(option, arg_name = "file")]
    certificate: Option<PathBuf>,
    /// local vpcd port (default: 35963)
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

fn main() -> Result<()> {
    let opts: Options = tpm2_cli::parse_cli();
    if opts.version {
        println!("tpm2cd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    tpm2_cli::check_backend()?;
    tpm2_cli::log_builder().try_init()?;
    tpm2_cli::handle_signals()?;
    let certificate = certificate::read(
        opts.certificate
            .as_deref()
            .context("specify --certificate")?,
    )?;
    let read = |file: Option<PathBuf>, slot| {
        file.map(|path| {
            Key::read(&path, slot, &certificate).with_context(|| path.display().to_string())
        })
        .transpose()
    };
    let keys = [
        read(opts.sign, Slot::Sign)?,
        read(opts.decrypt, Slot::Decrypt)?,
        read(opts.authenticate, Slot::Authenticate)?,
    ];
    ensure!(
        keys.iter().any(Option::is_some),
        "specify --sign, --decrypt or --authenticate"
    );
    #[cfg(unix)]
    let transport = {
        let path = opts.device.or_else(|| {
            std::env::var_os("TPM2CD_DEVICE")
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
        });
        #[cfg(target_os = "linux")]
        let path = path.unwrap_or_else(|| PathBuf::from("/dev/tpmrm0"));
        #[cfg(not(target_os = "linux"))]
        let path = path.context("specify --device or TPM2CD_DEVICE")?;
        tpm2_cli::open_transport(&path).with_context(|| path.display().to_string())?
    };
    #[cfg(windows)]
    let transport = tpm2_device::TpmTbsDevice::open()?;
    let mut card = Card::new(keys, TpmDevice::new(Box::new(transport)))?;
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, opts.port))
        .with_context(|| format!("connecting to vpcd on 127.0.0.1:{}", opts.port))?;
    log::info!("connected to vpcd on 127.0.0.1:{}", opts.port);
    serve(stream, &mut card)
}

fn serve(mut stream: TcpStream, card: &mut Card) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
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
        let mut frame = Zeroizing::new(vec![0; usize::from(u16::from_be_bytes(size))]);
        stream.read_exact(&mut frame)?;
        let reply = match frame.as_slice() {
            [0..=2] => {
                card.reset();
                continue;
            }
            // Direct convention, T=1, no historical bytes.
            [4] => Zeroizing::new(vec![0x3b, 0x80, 0x01, 0x81]),
            [..] if frame.len() >= 4 => card.exchange(&frame),
            _ => anyhow::bail!("invalid vpcd frame"),
        };
        stream.write_all(&u16::try_from(reply.len())?.to_be_bytes())?;
        stream.write_all(&reply)?;
    }
    Ok(())
}
