// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod terminal;

use self::terminal::NoEcho;
use super::{Import, ImportFormat};
use crate::io::{MAX_KEY_INPUT, read_bounded};
use anyhow::{Context, Result, anyhow, bail, ensure};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint},
    nid::Nid,
    pkey::{PKey, Private},
    rsa::RsaPrivateKeyBuilder,
};
use sequoia_openpgp::{
    Cert, Packet,
    armor::{Kind, Reader, ReaderMode},
    cert::prelude::*,
    crypto::{Password, mpi},
    packet::{Tag, header::CTB, key::SecretKeyMaterial},
    parse::{Dearmor, PacketParserBuilder, PacketParserResult, Parse},
    policy::{Argon2Limit, Policy, S2KContext, StandardPolicy},
    types::{Curve, RevocationStatus},
};
use std::time::SystemTime;
use tpm2_crypto::{TpmHash, TpmPublicTemplate};
use tpm2_protocol::data::TpmAlgId;
use zeroize::Zeroizing;

impl ImportFormat {
    pub(super) fn starts_with_openpgp_key(input: &[u8]) -> bool {
        let key_tag = input.first().is_some_and(|&byte| {
            CTB::try_from(byte)
                .is_ok_and(|ctb| matches!(ctb.tag(), Tag::SecretKey | Tag::PublicKey))
        });
        // A UTF-8 PEM preamble can begin with the same byte as a key packet.
        key_tag
            && matches!(
                Self::packet_parser(input),
                Ok(PacketParserResult::Some(packet))
                    if matches!(packet.packet, Packet::SecretKey(_) | Packet::PublicKey(_))
            )
    }

    fn packet_parser(input: &[u8]) -> Result<PacketParserResult<'_>> {
        PacketParserBuilder::from_bytes(input)?
            .dearmor(Dearmor::Disabled)
            .max_packet_size(16 * 1024)
            .build()
            .map_err(|_| anyhow!("invalid OpenPGP packet stream"))
    }

    fn parse_backup(self, input: &[u8]) -> Result<Cert> {
        let decoded;
        let input = if self == Self::OpenPgpArmor {
            let input = input.trim_ascii();
            ensure!(
                input
                    .split(|&byte| byte == b'\n')
                    .next()
                    .is_some_and(|line| line.trim_ascii_end() == Self::PRIVATE_ARMOR),
                "expected an OpenPGP private-key backup, not a public certificate"
            );
            let footer = b"-----END PGP PRIVATE KEY BLOCK-----";
            let body = input
                .strip_suffix(footer)
                .context("missing OpenPGP armor footer")?;
            ensure!(
                body.ends_with(b"\n")
                    && !body
                        .split(|&byte| byte == b'\n')
                        .any(|line| line.trim_ascii() == footer),
                "expected one OpenPGP armor block"
            );
            decoded = read_bounded(
                Reader::from_bytes(input, ReaderMode::Tolerant(Some(Kind::SecretKey))),
                MAX_KEY_INPUT,
            )
            .map_err(|_| anyhow!("invalid OpenPGP private-key armor"))?;
            &decoded[..]
        } else {
            input
        };
        let mut parser = Self::packet_parser(input)?;
        let mut packets = Vec::new();
        while let PacketParserResult::Some(packet) = parser {
            ensure!(packets.len() < 256, "too many packets in OpenPGP backup");
            ensure!(
                matches!(
                    packet.packet,
                    Packet::SecretKey(_)
                        | Packet::SecretSubkey(_)
                        | Packet::PublicKey(_)
                        | Packet::PublicSubkey(_)
                        | Packet::Signature(_)
                        | Packet::UserID(_)
                        | Packet::UserAttribute(_)
                        | Packet::Marker(_)
                ),
                "invalid, oversized or unsupported packet in OpenPGP backup"
            );
            let (packet, next) = packet
                .next()
                .map_err(|_| anyhow!("invalid OpenPGP packet stream"))?;
            packets.push(packet);
            parser = next;
        }
        Cert::from_packets(packets.into_iter())
            .map_err(|_| anyhow!("expected one transferable OpenPGP certificate"))
    }
}

impl Import {
    pub(super) fn parse_openpgp(
        &self,
        input: &[u8],
        format: ImportFormat,
    ) -> Result<(PKey<Private>, TpmPublicTemplate)> {
        let fingerprint = self
            .subkey
            .context("OpenPGP import requires --subkey <fingerprint>")?;
        let cert = format.parse_backup(input)?;
        let time = SystemTime::now();
        let mut policy = StandardPolicy::new();
        policy.clear_argon2_limits();
        policy.limit_argon2(Argon2Limit::new(Some(S2KContext::Key), 4, 4, 16));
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
        let subkey = cert
            .keys()
            .subkeys()
            .find(|ka| ka.key().version() == 4 && ka.key().fingerprint().as_bytes() == fingerprint)
            .context("no OpenPGP v4 subkey matches --subkey")?;
        let subkey = subkey
            .with_policy(&policy, time)
            .context("invalid OpenPGP subkey binding")?;
        subkey.alive().context("OpenPGP subkey is not live")?;
        ensure!(
            matches!(
                subkey.revocation_status(),
                RevocationStatus::NotAsFarAsWeKnow
            ),
            "OpenPGP subkey is revoked or possibly revoked"
        );
        let key = subkey.key();
        ensure!(
            key.pk_algo().for_signing()
                && subkey
                    .binding_signature()
                    .key_flags()
                    .is_some_and(|flags| flags.for_signing()),
            "OpenPGP subkey is not a signing key"
        );
        ensure!(
            subkey.primary_key_binding_signature().is_some(),
            "OpenPGP signing subkey is missing a valid back signature"
        );
        let description = match key.mpis() {
            mpi::PublicKey::ECDSA {
                curve: Curve::NistP256,
                ..
            } => "ecc-nist-p256:sha256:ecdsa".into(),
            mpi::PublicKey::RSA { n, e }
                if matches!(n.bits(), 2048 | 3072 | 4096) && e.value() == [1, 0, 1] =>
            {
                format!("rsa-{}:sha256:rsassa", n.bits())
            }
            _ => bail!(
                "expected a NIST P-256 or RSA-2048/3072/4096 signing subkey (RSA exponent 65537)"
            ),
        };
        let template = description.parse()?;
        ensure!(
            self.algorithm
                .as_ref()
                .is_none_or(|requested| *requested == template),
            "OpenPGP subkey requires the {description} template"
        );
        let key = key
            .parts_as_secret()
            .context("selected OpenPGP subkey has no private key material")?;
        let private = match key.secret() {
            SecretKeyMaterial::Unencrypted(secret) => {
                secret.map(|secret| Self::openpgp_private_key(key.mpis(), secret))?
            }
            SecretKeyMaterial::Encrypted(secret) => {
                ensure!(
                    secret.s2k().is_supported() && secret.algo().is_supported(),
                    "selected OpenPGP subkey is a stub or uses unsupported protection"
                );
                policy
                    .s2k(secret.s2k(), S2KContext::Key)
                    .context("OpenPGP backup KDF exceeds import limits")?;
                let password = NoEcho::prompt("OpenPGP backup passphrase: ")?;
                ensure!(
                    password.len() <= 1024,
                    "OpenPGP backup passphrase exceeds 1024 bytes"
                );
                let passphrase = Password::from(password.as_bytes());
                drop(password);
                let secret = secret.decrypt_with_policy(key, &passphrase, &policy, S2KContext::Key)
                    .map_err(|_| anyhow!("cannot unlock selected OpenPGP subkey: wrong passphrase or invalid backup"))?;
                secret.map(|secret| Self::openpgp_private_key(key.mpis(), secret))?
            }
        };
        Ok((private, template))
    }

    fn openpgp_private_key(
        public: &mpi::PublicKey,
        secret: &mpi::SecretKeyMaterial,
    ) -> Result<PKey<Private>> {
        let private_bn = |bytes: &[u8]| -> Result<BigNum> {
            let mut bn = BigNum::new_secure()?;
            bn.copy_from_slice(bytes)?;
            Ok(bn)
        };
        match (public, secret) {
            (mpi::PublicKey::ECDSA { q, .. }, mpi::SecretKeyMaterial::ECDSA { scalar }) => {
                ensure!(
                    scalar.value().len() <= 32,
                    "invalid OpenPGP P-256 private scalar"
                );
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
                let mut ctx = BigNumContext::new()?;
                let point = EcPoint::from_bytes(&group, q.value(), &mut ctx)?;
                let scalar = private_bn(scalar.value())?;
                let key = EcKey::from_private_components(&group, &scalar, &point)?;
                key.check_key()
                    .context("inconsistent OpenPGP EC key components")?;
                Ok(PKey::from_ec_key(key)?)
            }
            (mpi::PublicKey::RSA { n, e }, mpi::SecretKeyMaterial::RSA { d, p, q, .. }) => {
                let size = n.value().len();
                ensure!(
                    d.value().len() <= size
                        && p.value().len() == size / 2
                        && q.value().len() == size / 2,
                    "invalid OpenPGP RSA private component size"
                );
                let rsa = RsaPrivateKeyBuilder::new(
                    BigNum::from_slice(n.value())?,
                    BigNum::from_slice(e.value())?,
                    private_bn(d.value())?,
                )?
                .set_factors(private_bn(p.value())?, private_bn(q.value())?)?
                .build();
                ensure!(
                    rsa.check_key()
                        .context("inconsistent OpenPGP RSA key components")?,
                    "inconsistent OpenPGP RSA key components"
                );
                Ok(PKey::from_rsa(rsa)?)
            }
            _ => bail!("OpenPGP public and private key algorithms do not match"),
        }
    }

    pub(super) fn prompt_new_password(name_alg: TpmAlgId) -> Result<Zeroizing<String>> {
        let max = TpmHash::try_from(name_alg)?.size();
        let password = NoEcho::prompt("New TPM key password: ")?;
        ensure!(
            !password.is_empty() && password.len() <= max,
            "new TPM key password must be 1 to {max} bytes"
        );
        let confirmed = NoEcho::prompt("Confirm new TPM key password: ")?;
        ensure!(password == confirmed, "new TPM key passwords do not match");
        Ok(password)
    }
}
