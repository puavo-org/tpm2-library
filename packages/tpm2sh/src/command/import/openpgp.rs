// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod terminal;

use self::terminal::NoEcho;
use super::Import;
use anyhow::{Context, Result, anyhow, bail, ensure};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint},
    nid::Nid,
    pkey::{PKey, Private},
    rsa::RsaPrivateKeyBuilder,
};
use sequoia_openpgp::{
    crypto::{Password, mpi},
    packet::key::SecretKeyMaterial,
    policy::{Argon2Limit, Policy, S2KContext, StandardPolicy},
    types::{Curve, PublicKeyAlgorithm},
};
use tpm2_cli::openpgp::{Certificate, Selector, Slot, Subkey};
use tpm2_crypto::{TpmHash, TpmPublicTemplate};
use tpm2_protocol::data::TpmAlgId;
use zeroize::Zeroizing;

impl Import {
    pub(super) fn parse_openpgp(&self, input: &[u8]) -> Result<(PKey<Private>, TpmPublicTemplate)> {
        let fingerprint = self
            .subkey
            .context("OpenPGP import requires --subkey <fingerprint>")?;
        let mut policy = StandardPolicy::new();
        policy.clear_argon2_limits();
        policy.limit_argon2(Argon2Limit::new(Some(S2KContext::Key), 4, 4, 16));
        let cert = Certificate::backup(input, policy)?;
        let subkey = cert.find(&Selector::Fingerprint(&fingerprint))?;
        let template = self.openpgp_template(&subkey)?;
        let key = subkey
            .key
            .parts_as_secret()
            .context("selected OpenPGP subkey has no private key material")?;
        let convert =
            |secret: &mpi::SecretKeyMaterial| Self::openpgp_private_key(key.mpis(), secret);
        let private = match key.secret() {
            SecretKeyMaterial::Unencrypted(secret) => secret.map(convert)?,
            SecretKeyMaterial::Encrypted(secret) => {
                ensure!(
                    secret.s2k().is_supported() && secret.algo().is_supported(),
                    "selected OpenPGP subkey is a stub or uses unsupported protection"
                );
                cert.policy()
                    .s2k(secret.s2k(), S2KContext::Key)
                    .context("OpenPGP backup KDF exceeds import limits")?;
                let password = NoEcho::prompt("OpenPGP backup passphrase: ")?;
                ensure!(
                    password.len() <= 1024,
                    "OpenPGP backup passphrase exceeds 1024 bytes"
                );
                let passphrase = Password::from(password.as_bytes());
                drop(password);
                let secret = secret.decrypt_with_policy(key, &passphrase, cert.policy(), S2KContext::Key)
                    .map_err(|_| anyhow!("cannot unlock selected OpenPGP subkey: wrong passphrase or invalid backup"))?;
                secret.map(convert)?
            }
        };
        Ok((private, template))
    }

    fn openpgp_template(&self, subkey: &Subkey<'_>) -> Result<TpmPublicTemplate> {
        let key = subkey.key;
        let description = match key.mpis() {
            mpi::PublicKey::ECDSA {
                curve: Curve::NistP256,
                ..
            } => "ecc-nist-p256:sha256:ecdsa".into(),
            mpi::PublicKey::ECDH {
                curve: Curve::NistP256,
                ..
            } => "ecc-nist-p256:sha256:ecdh".into(),
            mpi::PublicKey::RSA { n, e }
                if key.pk_algo() == PublicKeyAlgorithm::RSAEncryptSign
                    && matches!(n.bits(), 2048 | 3072 | 4096)
                    && e.value() == [1, 0, 1] =>
            {
                let decrypt = subkey.slot == Slot::Decrypt;
                let scheme = if decrypt { "rsaes" } else { "rsassa" };
                format!("rsa-{}:sha256:{scheme}", n.bits())
            }
            _ => bail!(
                "expected NIST P-256 or general-purpose RSA-2048/3072/4096 (exponent 65537) matching the OpenPGP subkey usage"
            ),
        };
        let template = description.parse()?;
        ensure!(
            self.algorithm
                .as_ref()
                .is_none_or(|requested| *requested == template),
            "OpenPGP subkey requires the {description} template"
        );
        Ok(template)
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
            (mpi::PublicKey::ECDSA { q, .. }, mpi::SecretKeyMaterial::ECDSA { scalar })
            | (mpi::PublicKey::ECDH { q, .. }, mpi::SecretKeyMaterial::ECDH { scalar }) => {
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
