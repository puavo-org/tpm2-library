// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! `OpenPGP` certificate and subkey checks for provisioning and card startup.

use anyhow::{Context, Result, bail, ensure};
use sequoia_openpgp::{
    Cert, Packet,
    armor::{Kind, Reader, ReaderMode},
    cert::prelude::*,
    crypto::mpi,
    packet::{
        Key, Tag,
        header::CTB,
        key::{PublicParts, SubordinateRole},
    },
    parse::{Dearmor, PacketParserBuilder, PacketParserResult, Parse},
    policy::StandardPolicy,
    types::{Curve, PublicKeyAlgorithm, RevocationStatus},
};
use std::{fmt, io::Read, time::SystemTime};
use zeroize::Zeroizing;

/// Card slots in data-object order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Sign,
    Decrypt,
    Authenticate,
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sign => "signing",
            Self::Decrypt => "decryption",
            Self::Authenticate => "authentication",
        })
    }
}

/// Identify a subkey by its fingerprint or the public parameters of a `TPMKey`.
#[derive(PartialEq, Eq)]
pub enum Selector<'a> {
    Fingerprint(&'a [u8; 20]),
    P256(&'a [u8]),
    Rsa(&'a [u8]),
}

type PublicSubkey = Key<PublicParts, SubordinateRole>;

/// A checked binding between a subkey and one card slot.
pub struct Subkey<'a> {
    pub key: &'a PublicSubkey,
    pub slot: Slot,
}

impl Selector<'_> {
    fn matches(&self, key: &PublicSubkey) -> bool {
        if key.version() != 4 {
            return false;
        }
        match self {
            Self::Fingerprint(fpr) => key.fingerprint().as_bytes() == *fpr,
            _ => Self::material(key).as_ref() == Some(self),
        }
    }

    fn material(key: &PublicSubkey) -> Option<Selector<'_>> {
        match key.mpis() {
            mpi::PublicKey::ECDSA {
                curve: Curve::NistP256,
                q,
            }
            | mpi::PublicKey::ECDH {
                curve: Curve::NistP256,
                q,
                ..
            } => Some(Selector::P256(q.value())),
            mpi::PublicKey::RSA { n, e }
                if key.pk_algo() == PublicKeyAlgorithm::RSAEncryptSign
                    && e.value() == [1, 0, 1] =>
            {
                Some(Selector::Rsa(n.value()))
            }
            _ => None,
        }
    }
}

/// A single certificate checked at one reference time.
pub struct Certificate {
    cert: Cert,
    policy: StandardPolicy<'static>,
    time: SystemTime,
}

impl Certificate {
    /// Reads a bounded public certificate without consulting a keyring.
    ///
    /// # Errors
    /// Rejects secret packets, invalid certificates and inputs over 1 MiB.
    pub fn read_public(reader: impl Read) -> Result<Self> {
        const LIMIT: usize = 1024 * 1024;
        let mut input = Zeroizing::new(Vec::with_capacity(LIMIT + 2));
        reader.take(LIMIT as u64 + 1).read_to_end(&mut input)?;
        ensure!(input.len() <= LIMIT, "OpenPGP certificate exceeds 1 MiB");
        Self::parse(&input, Kind::PublicKey, StandardPolicy::new())
    }

    /// Parses the bounded secret-key input supplied by the importer.
    ///
    /// # Errors
    /// Rejects malformed packets or an unusable primary key.
    pub fn backup(input: &[u8], policy: StandardPolicy<'static>) -> Result<Self> {
        Self::parse(input, Kind::SecretKey, policy)
    }

    fn packets(input: &[u8]) -> Result<PacketParserResult<'_>> {
        PacketParserBuilder::from_bytes(input)?
            .dearmor(Dearmor::Disabled)
            .max_packet_size(16 * 1024)
            .build()
            .map_err(|_| anyhow::anyhow!("invalid OpenPGP packet stream"))
    }

    /// Check the first packet, since a PEM preamble can start with a key tag.
    #[must_use]
    pub fn starts_with_key(input: &[u8]) -> bool {
        input.first().is_some_and(|&byte| {
            CTB::try_from(byte)
                .is_ok_and(|ctb| matches!(ctb.tag(), Tag::SecretKey | Tag::PublicKey))
        }) && matches!(
            Self::packets(input),
            Ok(PacketParserResult::Some(packet))
                if matches!(packet.packet, Packet::SecretKey(_) | Packet::PublicKey(_))
        )
    }

    fn parse(input: &[u8], kind: Kind, policy: StandardPolicy<'static>) -> Result<Self> {
        let public = kind == Kind::PublicKey;
        let mut decoded = Zeroizing::new(Vec::new());
        let binary = if input.trim_ascii_start().starts_with(b"-----BEGIN") {
            let label = if public { "PUBLIC" } else { "PRIVATE" };
            let header = format!("-----BEGIN PGP {label} KEY BLOCK-----");
            let footer = format!("-----END PGP {label} KEY BLOCK-----");
            let armor = input.trim_ascii();
            let mut lines = armor.split(|&b| b == b'\n').map(<[u8]>::trim_ascii_end);
            ensure!(
                lines.next() == Some(header.as_bytes())
                    && lines.next_back() == Some(footer.as_bytes())
                    && !lines.any(|line| line.trim_ascii_start().starts_with(b"-----")),
                "expected one OpenPGP {label} key armor block"
            );
            decoded.reserve_exact(armor.len() + 2);
            Reader::from_bytes(armor, ReaderMode::Tolerant(Some(kind)))
                .take(armor.len() as u64 + 1)
                .read_to_end(&mut decoded)
                .context("invalid OpenPGP armor")?;
            ensure!(decoded.len() <= armor.len(), "oversized OpenPGP armor");
            decoded.as_slice()
        } else {
            input
        };
        let mut parser = Self::packets(binary)?;
        let mut packets = Vec::new();
        while let PacketParserResult::Some(packet) = parser {
            ensure!(packets.len() < 256, "too many OpenPGP packets");
            match packet.packet {
                Packet::SecretKey(_) | Packet::SecretSubkey(_) => {
                    ensure!(!public, "export only the public certificate");
                }
                Packet::PublicKey(_)
                | Packet::PublicSubkey(_)
                | Packet::Signature(_)
                | Packet::UserID(_)
                | Packet::UserAttribute(_)
                | Packet::Marker(_) => (),
                _ => bail!("invalid, oversized or unsupported OpenPGP packet"),
            }
            let (packet, next) = packet
                .next()
                .map_err(|_| anyhow::anyhow!("invalid OpenPGP packet stream"))?;
            packets.push(packet);
            parser = next;
        }
        let cert = Cert::from_packets(packets.into_iter())
            .map_err(|_| anyhow::anyhow!("expected one transferable OpenPGP certificate"))?;
        let time = SystemTime::now();
        let valid = cert
            .with_policy(&policy, time)
            .context("invalid OpenPGP primary key or self-signature")?;
        valid.alive().context("OpenPGP primary key is not live")?;
        ensure!(
            matches!(
                valid.revocation_status(),
                RevocationStatus::NotAsFarAsWeKnow
            ),
            "OpenPGP primary key is revoked or possibly revoked"
        );
        Ok(Self { cert, policy, time })
    }

    #[must_use]
    pub fn policy(&self) -> &StandardPolicy<'static> {
        &self.policy
    }

    fn unique(
        &self,
        selector: &Selector<'_>,
    ) -> Result<SubordinateKeyAmalgamation<'_, PublicParts>> {
        let mut matches = self
            .cert
            .keys()
            .subkeys()
            .filter(|ka| selector.matches(ka.key()));
        let key = matches.next().context(match selector {
            Selector::Fingerprint(_) => "no OpenPGP v4 subkey matches --subkey",
            _ => "no matching public subkey in the certificate",
        })?;
        ensure!(matches.next().is_none(), "ambiguous subkey match");
        Ok(key)
    }

    /// Selects one live, bound version 4 subkey and its card slot.
    ///
    /// # Errors
    /// Rejects absent, revoked or unsuitable subkeys and ambiguous matches
    /// by fingerprint or card public parameters.
    pub fn find(&self, selector: &Selector<'_>) -> Result<Subkey<'_>> {
        let key = self.unique(selector)?;
        if matches!(selector, Selector::Fingerprint(_))
            && let Some(material) = Selector::material(key.key())
        {
            self.unique(&material)?;
        }
        let valid = key
            .with_policy(&self.policy, self.time)
            .context("invalid OpenPGP subkey binding")?;
        valid.alive().context("OpenPGP subkey is not live")?;
        ensure!(
            matches!(
                valid.revocation_status(),
                RevocationStatus::NotAsFarAsWeKnow
            ),
            "OpenPGP subkey is revoked or possibly revoked"
        );
        let flags = valid
            .binding_signature()
            .key_flags()
            .context("OpenPGP subkey binding has no key flags")?;
        let encrypt = flags.for_transport_encryption() || flags.for_storage_encryption();
        let slot = match (
            flags.for_certification(),
            flags.for_signing(),
            encrypt,
            flags.for_authentication(),
        ) {
            (false, true, false, false) => {
                ensure!(
                    valid.primary_key_binding_signature().is_some(),
                    "OpenPGP signing subkey is missing a valid back signature"
                );
                Slot::Sign
            }
            (false, false, true, false) => Slot::Decrypt,
            (false, false, false, true) => Slot::Authenticate,
            _ => bail!(
                "expected a signing-only, encryption-only or authentication-only OpenPGP subkey"
            ),
        };
        match valid.key().mpis() {
            mpi::PublicKey::ECDSA { .. } => ensure!(slot != Slot::Decrypt, "ECDSA cannot decrypt"),
            mpi::PublicKey::ECDH { .. } => {
                ensure!(slot == Slot::Decrypt, "ECDH requires encryption usage");
            }
            _ => (),
        }
        Ok(Subkey {
            key: valid.key(),
            slot,
        })
    }
}
