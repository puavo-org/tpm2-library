// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{KeyKind, ObjectStore, Primary, PrimaryId, PrimaryRole};
use crate::{
    command::EndorsementKey,
    io::{read_binary, read_public_file},
    service::Profile,
};
use anyhow::{Context, Result, anyhow, ensure};
use openssl::{
    asn1::{Asn1Object, Asn1OctetString, Asn1Time},
    bn::{BigNum, MsbOption},
    hash::MessageDigest,
    pkey::{PKey, Private},
    stack::Stack,
    x509::{
        X509, X509Extension, X509Name, X509StoreContext,
        extension::{AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage},
        store::{X509Store, X509StoreBuilder},
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use std::{path::Path, rc::Rc};
use tpm2_crypto::TpmHash;
use tpm2_protocol::data::{TpmAlgId, TpmRh};
use x509_cert::{
    attr::AttributeTypeAndValue,
    der::{
        Encode,
        asn1::{Any, Utf8StringRef},
    },
    ext::pkix::{SubjectAltName, name::GeneralName},
    name::{RdnSequence, RelativeDistinguishedName},
};

struct Issuer {
    cert: X509,
    key: PKey<Private>,
    store: X509Store,
}

impl Issuer {
    fn load(cert: &Path, key: &Path) -> Result<Self> {
        let cert = X509::from_pem(&read_public_file(cert, 64 * 1024)?)
            .context("invalid PEM CA certificate")?;
        EndorsementKey::check_issuer(&cert)?;
        let key = PKey::private_key_from_pem_passphrase(&read_binary(Some(key), 64 * 1024)?, b"")
            .context("expected an unencrypted PEM CA key")?;
        ensure!(
            cert.public_key()?.public_eq(&key),
            "CA certificate and key do not match"
        );
        let mut store = X509StoreBuilder::new()?;
        store.add_cert(cert.clone())?;
        let mut params = X509VerifyParam::new()?;
        #[cfg(feature = "openssl")]
        params.set_auth_level(2);
        params.set_flags(
            X509VerifyFlags::X509_STRICT
                | X509VerifyFlags::PARTIAL_CHAIN
                | X509VerifyFlags::CHECK_SS_SIGNATURE,
        )?;
        store.set_param(&params)?;
        Ok(Self {
            cert,
            key,
            store: store.build(),
        })
    }

    fn identity(profile: &Profile) -> Result<X509Extension> {
        let properties = &profile.properties;
        let vendor = properties.vendor.map(u32::to_be_bytes);
        let model = str::from_utf8(vendor.as_flattened())?.trim_end_matches('\0');
        let manufacturer = format!("id:{:08X}", properties.manufacturer);
        let [high, low] = properties.firmware;
        let version = format!("id:{high:08X}{low:08X}");
        let mut name = RdnSequence::default();
        for (oid, text) in [
            (EndorsementKey::MANUFACTURER, manufacturer.as_str()),
            (EndorsementKey::MODEL, model),
            (EndorsementKey::VERSION, version.as_str()),
        ] {
            let attr = AttributeTypeAndValue {
                oid,
                value: Any::encode_from(&Utf8StringRef::new(text)?)?,
            };
            name.0
                .push(RelativeDistinguishedName::try_from(vec![attr])?);
        }
        let san = SubjectAltName(vec![GeneralName::DirectoryName(name)]);
        let oid = Asn1Object::from_str("2.5.29.17")?;
        let der = Asn1OctetString::new_from_bytes(&san.to_der()?)?;
        Ok(X509Extension::new_from_der(&oid, true, &der)?)
    }

    fn issue(&self, primary: &Primary, profile: &Profile) -> Result<Vec<u8>> {
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let mut serial = BigNum::new()?;
        serial.rand(159, MsbOption::ONE, false)?;
        cert.set_serial_number(serial.to_asn1_integer()?.as_ref())?;
        cert.set_issuer_name(self.cert.subject_name())?;
        cert.set_subject_name(&X509Name::builder()?.build())?;
        cert.set_pubkey(&primary.key)?;
        cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
        cert.set_not_after(self.cert.not_after())?;
        cert.append_extension(BasicConstraints::new().critical().build()?)?;
        let mut usage = KeyUsage::new();
        match primary.id.algorithm {
            KeyKind::Rsa2048 => usage.key_encipherment(),
            KeyKind::EccP256 => usage.key_agreement(),
        };
        cert.append_extension(usage.critical().build()?)?;
        cert.append_extension(
            ExtendedKeyUsage::new()
                .other(&EndorsementKey::EK_CERTIFICATE.to_string())
                .build()?,
        )?;
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&cert.x509v3_context(Some(&self.cert), None))?;
        cert.append_extension(aki)?;
        cert.append_extension(Self::identity(profile)?)?;
        cert.sign(&self.key, MessageDigest::sha256())?;
        let leaf = cert.build();
        let mut ctx = X509StoreContext::new()?;
        let untrusted = Stack::new()?;
        let (valid, error) = ctx.init(&self.store, &leaf, &untrusted, |ctx| {
            Ok((ctx.verify_cert()?, ctx.error()))
        })?;
        ensure!(valid, "EK certificate verification: {error}");
        Ok(leaf.to_der()?)
    }
}

impl ObjectStore {
    pub(in crate::service) fn provision(
        &mut self,
        profile: &Profile,
        cert: &Path,
        key: &Path,
    ) -> Result<()> {
        let issuer = Issuer::load(cert, key)?;
        for (alg, algorithm) in [
            (TpmAlgId::Rsa, KeyKind::Rsa2048),
            (TpmAlgId::Ecc, KeyKind::EccP256),
        ] {
            if !profile.algorithms.contains_key(&alg) {
                continue;
            }
            let id = PrimaryId {
                hierarchy: TpmRh::Endorsement,
                algorithm,
                hash: TpmHash::Sha256,
                role: PrimaryRole::Endorsement,
            };
            let primary =
                Primary::generate(id).map_err(|rc| anyhow!("cannot generate {alg} EK: {rc}"))?;
            self.install_certificate(&primary, issuer.issue(&primary, profile)?)?;
            self.primaries.insert(id, Rc::new(primary));
        }
        Ok(())
    }
}
