// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod fetch;
mod status;
mod trust;

use crate::{command::Read, io::read_public_file, task::TaskState};
use anyhow::{Context, Result, bail, ensure};
use openssl::{
    nid::Nid,
    pkey::Id,
    x509::{X509, X509Ref},
};
use std::path::Path;
use tpm2_crypto::{TpmEccExternalKey, TpmRsaExternalKey};
use tpm2_device::TpmDevice;
use tpm2_protocol::data::{TpmAlgId, TpmuPublicId};
use x509_cert::{
    Certificate, TbsCertificate, Version,
    der::{
        Decode, Reader,
        asn1::{Any, ObjectIdentifier, SetOfVec, Utf8StringRef},
        pem,
    },
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
        SubjectAltName, SubjectDirectoryAttributes, name::GeneralName,
    },
};

pub(crate) const RSA_EK_CERT: u32 = 0x01c0_0002;
pub(crate) const ECC_EK_CERT: u32 = 0x01c0_000a;

pub(crate) enum EndorsementKey {
    Rsa(Box<TpmRsaExternalKey>),
    Ecc(TpmEccExternalKey),
}

impl EndorsementKey {
    pub(crate) const EK_CERTIFICATE: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.23.133.8.1");
    pub(crate) const MANUFACTURER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.1");
    pub(crate) const MODEL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.2");
    pub(crate) const VERSION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.3");

    fn from_certificate(cert: &X509Ref) -> Result<Self> {
        let key = cert.public_key()?;
        match key.id() {
            Id::RSA => {
                let rsa = key.rsa()?;
                ensure!(
                    rsa.n().num_bits() == 2048 && rsa.n().is_odd() && rsa.e().to_vec() == [1, 0, 1],
                    "expected an RSA-2048 EK with exponent 65537"
                );
                Ok(Self::Rsa(Box::new(TpmRsaExternalKey::try_from(&key)?)))
            }
            Id::EC => {
                let ec = key.ec_key()?;
                ensure!(
                    ec.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
                    "expected a P-256 EK"
                );
                ec.check_key()?;
                Ok(Self::Ecc(TpmEccExternalKey::try_from(&key)?))
            }
            _ => bail!("expected an RSA or ECC EK"),
        }
    }

    /// Reads the EK certificate for `kind` from its low-range NV index and
    /// returns it with the public key identifier that it certifies.
    pub(super) fn read_certificate(
        state: &mut TaskState,
        device: &mut TpmDevice,
        kind: TpmAlgId,
    ) -> Result<(Vec<u8>, TpmuPublicId)> {
        let index = match kind {
            TpmAlgId::Rsa => RSA_EK_CERT,
            TpmAlgId::Ecc => ECC_EK_CERT,
            _ => bail!("unsupported EK type"),
        };
        let mut der = Read::read_nv_index(state, device, index.into())
            .with_context(|| format!("reading EK certificate at {index:08x}"))?;
        let cert = Self::certificate(&der)
            .with_context(|| format!("invalid EK certificate at {index:08x}"))?;
        let id = match Self::from_certificate(&cert)? {
            Self::Rsa(key) => TpmuPublicId::Rsa(*key.public_key()),
            Self::Ecc(key) => TpmuPublicId::Ecc(*key.unique()),
        };
        Ok((std::mem::take(&mut *der), id))
    }

    pub(super) fn verify(der: &[u8], ca: &Path, offline: bool) -> Result<Self> {
        let cert = Self::certificate(der).context("invalid EK certificate")?;
        let leaf =
            Certificate::from_der(&cert.to_der()?).context("invalid EK certificate encoding")?;
        let key = Self::from_certificate(&cert)?;
        key.verify_profile(&leaf.tbs_certificate)?;
        trust::Trust::load(ca)?.verify(&cert, offline)?;
        Ok(key)
    }

    fn certificate(input: &[u8]) -> Result<X509> {
        let decoded;
        let der = if input.starts_with(&[0x30]) {
            input
        } else {
            let pem = input.trim_ascii();
            ensure!(
                pem.starts_with(b"-----BEGIN CERTIFICATE-----"),
                "expected a PEM or DER certificate"
            );
            let (_, bytes) = pem::decode_vec(pem).map_err(x509_cert::der::Error::from)?;
            decoded = bytes;
            &decoded
        };
        let cert = X509::from_der(der)?;
        ensure!(
            cert.to_der()? == der,
            "invalid or trailing certificate data"
        );
        Ok(cert)
    }

    fn authorities(path: &Path, mut add: impl FnMut(X509) -> Result<()>) -> Result<()> {
        let bytes = read_public_file(path, fetch::Resource::Issuer.limit())?;
        if bytes.starts_with(&[0x30]) {
            return add(Self::certificate(&bytes)?);
        }
        let bundle = str::from_utf8(&bytes)?.trim_ascii();
        ensure!(!bundle.is_empty(), "empty authority bundle");
        for block in bundle.split_inclusive("-----END CERTIFICATE-----") {
            add(Self::certificate(block.as_bytes())?)?;
        }
        Ok(())
    }

    pub(crate) fn check_issuer(issuer: &X509Ref) -> Result<()> {
        const ANY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
        let ca = Certificate::from_der(&issuer.to_der()?)?.tbs_certificate;
        #[cfg(not(feature = "openssl"))]
        {
            use x509_cert::ext::pkix::SubjectKeyIdentifier;

            ensure!(
                ca.version == Version::V3 && !ca.subject.is_empty() && !ca.issuer.is_empty(),
                "invalid EK issuer certificate"
            );
            ensure!(
                ca.get::<SubjectKeyIdentifier>()?
                    .is_some_and(|(critical, id)| !critical && !id.0.as_bytes().is_empty()),
                "invalid EK issuer subject key identifier"
            );
            match ca.get::<AuthorityKeyIdentifier>()? {
                Some((false, aki)) if aki.key_identifier.is_some() => (),
                None if ca.subject == ca.issuer => (),
                _ => bail!("invalid EK issuer authority key identifier"),
            }
            let key = issuer.public_key()?;
            ensure!(
                match key.id() {
                    Id::RSA | Id::RSA_PSS => key.bits() >= 2048,
                    Id::EC => key.bits() >= 224,
                    _ => false,
                },
                "weak or unsupported EK issuer key"
            );
            ensure!(
                ca.get::<BasicConstraints>()?
                    .is_some_and(|(critical, bc)| critical && bc.ca)
                    && ca
                        .get::<KeyUsage>()?
                        .is_some_and(|(_, usage)| usage.key_cert_sign()),
                "invalid EK issuer constraints or key usage"
            );
        }
        if let Some((_, usage)) = ca.get::<ExtendedKeyUsage>()? {
            ensure!(
                usage.0.contains(&Self::EK_CERTIFICATE) || usage.0.contains(&ANY_USAGE),
                "issuer does not permit EK certificates"
            );
        }
        Ok(())
    }

    fn verify_issuers(chain: Option<&openssl::stack::StackRef<X509>>) -> Result<Vec<X509>> {
        let chain = chain.context("missing verified EK certificate chain")?;
        ensure!(chain.len() >= 2, "EK certificate must be issued by a CA");
        #[cfg(not(feature = "openssl"))]
        for cert in chain.iter().take(chain.len() - 1) {
            ensure!(
                matches!(
                    cert.signature_algorithm().object().nid(),
                    Nid::SHA256WITHRSAENCRYPTION
                        | Nid::SHA384WITHRSAENCRYPTION
                        | Nid::SHA512WITHRSAENCRYPTION
                        | Nid::ECDSA_WITH_SHA256
                        | Nid::ECDSA_WITH_SHA384
                        | Nid::ECDSA_WITH_SHA512
                ),
                "weak or unsupported EK certificate signature"
            );
        }
        for issuer in chain.iter().skip(1) {
            Self::check_issuer(issuer)?;
        }
        Ok(chain.iter().map(X509Ref::to_owned).collect())
    }

    fn verify_profile(&self, cert: &TbsCertificate) -> Result<()> {
        ensure!(
            cert.version == Version::V3,
            "expected an X.509 v3 EK certificate"
        );
        let serial = cert.serial_number.as_bytes();
        ensure!(
            serial.first().is_some_and(|&b| b < 0x80) && serial != [0],
            "EK serial number must be positive"
        );
        let (critical, constraints) = cert
            .get::<BasicConstraints>()?
            .context("missing EK basic constraints")?;
        ensure!(
            critical && !constraints.ca && constraints.path_len_constraint.is_none(),
            "expected a non-CA EK certificate with critical basic constraints"
        );
        let (critical, aki) = cert
            .get::<AuthorityKeyIdentifier>()?
            .context("missing EK authority key identifier")?;
        ensure!(
            !critical
                && aki
                    .key_identifier
                    .is_some_and(|id| !id.as_bytes().is_empty()),
            "invalid EK authority key identifier"
        );
        let (critical, usage) = cert.get::<KeyUsage>()?.context("missing EK key usage")?;
        ensure!(critical, "EK key usage must be critical");
        if let Some((critical, eku)) = cert.get::<ExtendedKeyUsage>()? {
            ensure!(
                !critical && eku.0.contains(&Self::EK_CERTIFICATE),
                "invalid EK extended key usage"
            );
        }
        let expected = match self {
            Self::Rsa(_) => KeyUsages::KeyEncipherment,
            Self::Ecc(_) => KeyUsages::KeyAgreement,
        };
        ensure!(usage.0 == expected, "invalid usage for a decryption EK");
        Self::verify_identity(cert)?;
        Self::verify_specification(cert)
    }

    fn verify_identity(cert: &TbsCertificate) -> Result<()> {
        let (critical, san) = cert
            .get::<SubjectAltName>()?
            .context("missing EK subject alternative name")?;
        ensure!(
            critical || !cert.subject.0.is_empty(),
            "empty EK subject requires a critical SAN"
        );
        let mut names = san.0.iter().filter_map(|name| match name {
            GeneralName::DirectoryName(name) => Some(name),
            _ => None,
        });
        let name = names.next().context("missing TPM directory name")?;
        ensure!(names.next().is_none(), "ambiguous TPM directory name");
        for oid in [Self::MANUFACTURER, Self::MODEL, Self::VERSION] {
            let mut attributes = name
                .0
                .iter()
                .flat_map(|rdn| rdn.0.iter())
                .filter(|attr| attr.oid == oid);
            let attr = attributes
                .next()
                .with_context(|| format!("missing TPM attribute {oid}"))?;
            ensure!(attributes.next().is_none(), "duplicate TPM attribute {oid}");
            let text = attr.value.decode_as::<Utf8StringRef>()?;
            let value = text.as_str();
            ensure!(
                !value.trim().is_empty() && !value.contains('\0'),
                "invalid TPM attribute {oid}"
            );
            if oid != Self::MODEL {
                ensure!(
                    value.strip_prefix("id:").is_some_and(|hex| {
                        (oid == Self::VERSION || hex.len() == 8)
                            && !hex.is_empty()
                            && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    }),
                    "invalid TPM identifier {oid}"
                );
            }
        }
        Ok(())
    }

    fn verify_specification(cert: &TbsCertificate) -> Result<()> {
        const SPECIFICATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.16");
        let Some((critical, attrs)) = cert.get::<SubjectDirectoryAttributes>()? else {
            return Ok(());
        };
        ensure!(!critical, "critical EK subject directory attributes");
        let mut specs = attrs.0.iter().filter(|attr| attr.oid == SPECIFICATION);
        let spec = specs.next().context("missing TPM specification")?;
        let values = spec.value.decode_as::<SetOfVec<Any>>()?;
        ensure!(
            specs.next().is_none() && values.len() == 1,
            "ambiguous TPM specification"
        );
        let value = values.get(0).context("missing TPM specification value")?;
        let family = value.sequence(|reader| {
            let family = reader.decode::<Utf8StringRef>()?;
            reader.decode::<u32>()?;
            reader.decode::<u32>()?;
            Ok(family)
        })?;
        ensure!(
            family.as_str() == "2.0",
            "expected a TPM 2.0 EK certificate"
        );
        Ok(())
    }
}
