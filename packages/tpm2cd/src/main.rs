// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Serve a virtual `OpenPGP` card and experimental FIDO2 discovery.

#![deny(clippy::all, clippy::pedantic)]

mod card;
#[cfg(target_os = "linux")]
mod ctaphid;
mod key;
mod policy;
#[cfg(target_os = "linux")]
#[path = "host/linux/uhid.rs"]
mod uhid;

use anyhow::{Context, Result, ensure};
use argh::FromArgs;
use card::Card;
use key::{Key, Slot};
use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    num::NonZeroU16,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};
use tpm2_cli::TEARDOWN;
use tpm2_crypto::TpmHash;
use tpm2_protocol::data::Tpm2bAuth;
use zeroize::{Zeroize, Zeroizing};

#[derive(argh::FromArgValue)]
enum ParentAuthFormat {
    Text,
    Hex,
}

#[derive(FromArgs)]
#[argh(
    description = "Serve a virtual OpenPGP card or a discoverable FIDO2 device, or both.",
    usage = "[options] [--openpgp <certificate> (-s <key> | -e <key> | -a <key>)...] [--fido2] | -V",
    note = "Select at least one application. Specify one loadable TPMKey per OpenPGP slot.",
    help_triggers("-h", "--help", "help")
)]
struct Options {
    #[argh(
        option,
        arg_name = "certificate",
        description = "public OpenPGP certificate (binary or ASCII armor)"
    )]
    openpgp: Option<PathBuf>,
    #[argh(option, short = 's', arg_name = "key", description = "TPMKey")]
    sign: Option<PathBuf>,
    #[argh(option, short = 'e', arg_name = "key", description = "TPMKey")]
    encrypt: Option<PathBuf>,
    #[argh(
        option,
        short = 'a',
        long = "auth",
        arg_name = "key",
        description = "TPMKey"
    )]
    authenticate: Option<PathBuf>,
    /// local vpcd port for the card reader (default: 35963)
    #[argh(option, arg_name = "port")]
    vpcd_port: Option<NonZeroU16>,
    /// enable experimental FIDO2 discovery only (Linux UHID; no credentials)
    #[argh(switch)]
    fido2: bool,
    /// run once at startup to read the storage parent password (default: empty)
    #[argh(option, arg_name = "command")]
    parent_auth_cmd: Option<tpm2_cli::SecretCommand>,
    /// output format of --parent-auth-cmd: text (default) or hex
    #[argh(option, arg_name = "format")]
    parent_auth_format: Option<ParentAuthFormat>,
    /// check key loading or UHID access for the selected applications, then exit
    #[argh(switch)]
    check: bool,
    #[cfg(unix)]
    #[cfg_attr(
        target_os = "linux",
        argh(description = "TPM device path (default: TPM2CD_DEVICE or /dev/tpmrm0)")
    )]
    #[cfg_attr(
        not(target_os = "linux"),
        argh(description = "TPM device path (default: TPM2CD_DEVICE)")
    )]
    #[argh(
        option,
        short = 'd',
        arg_name = "path",
        default = "tpm2_cli::Device::default()"
    )]
    device: tpm2_cli::Device,
    #[cfg(windows)]
    /// connect to a local software TPM named pipe instead of Windows TBS
    #[argh(
        option,
        long = "pipe",
        arg_name = "name",
        default = "tpm2_cli::Device::default()"
    )]
    device: tpm2_cli::Device,
    /// print version
    #[argh(switch, short = 'V')]
    version: bool,
}

impl Options {
    fn validate(&self) -> Result<()> {
        use tpm2_cli::UsageError;

        let slots = self.sign.is_some() || self.encrypt.is_some() || self.authenticate.is_some();
        if self.openpgp.is_some() {
            ensure!(
                slots,
                UsageError("specify at least one of --sign, --encrypt or --auth")
            );
        } else {
            ensure!(
                !slots,
                UsageError("--sign, --encrypt and --auth require --openpgp")
            );
            ensure!(
                self.vpcd_port.is_none(),
                UsageError("--vpcd-port requires --openpgp")
            );
            ensure!(self.fido2, UsageError("specify --openpgp or --fido2"));
            ensure!(
                !self.device.specified() && self.parent_auth_cmd.is_none(),
                UsageError("TPM and storage parent options require --openpgp")
            );
        }
        ensure!(
            self.parent_auth_format.is_none() || self.parent_auth_cmd.is_some(),
            UsageError("--parent-auth-format requires --parent-auth-cmd")
        );
        ensure!(
            !self.fido2 || cfg!(target_os = "linux"),
            UsageError("--fido2 requires Linux UHID")
        );
        Ok(())
    }
    fn parent_auth(&self) -> Result<Zeroizing<Tpm2bAuth>> {
        let Some(command) = &self.parent_auth_cmd else {
            return Ok(Zeroizing::default());
        };
        let hex = matches!(self.parent_auth_format, Some(ParentAuthFormat::Hex));
        let value = command
            .read(TpmHash::Sha256.size(), hex)
            .context("reading storage parent password")?;
        Ok(Zeroizing::new(Tpm2bAuth::try_from(value.as_slice())?))
    }
    fn read_keys(&self, certificate: &Path) -> Result<[Option<Key>; 3]> {
        let slots = [
            (Slot::Sign, self.sign.as_ref()),
            (Slot::Decrypt, self.encrypt.as_ref()),
            (Slot::Authenticate, self.authenticate.as_ref()),
        ];
        let certificate = tpm2_cli::openpgp::Certificate::read_public(
            std::fs::File::open(certificate).with_context(|| certificate.display().to_string())?,
        )?;
        let mut keys: [Option<Key>; 3] = Default::default();
        for (expected, path) in slots {
            let Some(path) = path else { continue };
            let key = Key::read(path, &certificate).with_context(|| path.display().to_string())?;
            ensure!(
                key.slot == expected,
                "{}: expected {expected} key, found {} key",
                path.display(),
                key.slot
            );
            keys[expected as usize] = Some(key);
        }
        let mut present = slots
            .into_iter()
            .filter_map(|(slot, path)| path.zip(keys[slot as usize].as_ref()));
        if let Some((first_path, first)) = present.next() {
            for (path, key) in present {
                ensure!(
                    key.policy.binding == first.policy.binding,
                    "{} and {} must share the same parent, PIN index and NV Name",
                    first_path.display(),
                    path.display()
                );
            }
        }
        Ok(keys)
    }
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
    opts.validate()?;
    tpm2_cli::check_backend()?;
    tpm2_cli::log_builder().try_init()?;
    TEARDOWN.install()?;
    #[cfg(target_os = "linux")]
    let hid = opts.fido2.then(uhid::open).transpose()?;
    let check = opts.check;
    let port = opts.vpcd_port.map_or(35963, NonZeroU16::get);
    let card = open_card(opts)?;
    if check {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if let Some(hid) = hid {
        let Some(card) = card else {
            return uhid::serve(&hid);
        };
        let worker = std::thread::Builder::new()
            .name("uhid".into())
            .spawn(move || {
                let result = uhid::serve(&hid);
                TEARDOWN.request();
                result
            })?;
        let result = serve_card(card, port);
        TEARDOWN.request();
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("UHID thread panicked"))??;
        return result;
    }
    serve_card(card.context("missing OpenPGP card")?, port)
}

fn open_card(opts: Options) -> Result<Option<Card>> {
    let Some(certificate) = &opts.openpgp else {
        return Ok(None);
    };
    let keys = opts.read_keys(certificate)?;
    let parent_auth = opts.parent_auth()?;
    #[cfg(unix)]
    let device = match opts.device.open("TPM2CD_DEVICE") {
        Ok(device) => device,
        Err(tpm2_cli::DeviceError::Missing) => {
            return Err(tpm2_cli::UsageError(
                "specify a TPM device with --device or TPM2CD_DEVICE",
            )
            .into());
        }
        Err(err) => return Err(err.into()),
    };
    #[cfg(windows)]
    let device = opts.device.open()?;
    Ok(Some(Card::new(keys, device, parent_auth)?))
}

fn serve_card(mut card: Card, port: u16) -> Result<()> {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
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
    while !TEARDOWN.requested() {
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
