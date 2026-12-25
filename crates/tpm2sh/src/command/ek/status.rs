// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::fetch::{Discovery, Resource};
use crate::io::read_public_file;
use anyhow::{Context, Result, bail, ensure};
use openssl::{
    hash::MessageDigest,
    nid::Nid,
    ocsp::{OcspCertId, OcspCertStatus, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus},
    stack::Stack,
    x509::{
        X509, X509Crl, X509Ref, X509StoreContext,
        store::{X509Store, X509StoreBuilder},
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use std::path::PathBuf;

enum Status {
    Good,
    Revoked,
}

// The full path was verified first. Pin each check to its actual issuer.
fn issuer_store(issuer: &X509Ref, crl: Option<&X509Crl>) -> Result<X509Store> {
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(issuer.to_owned())?;
    let mut params = X509VerifyParam::new()?;
    #[cfg(feature = "openssl")]
    params.set_auth_level(2);
    let mut flags = X509VerifyFlags::PARTIAL_CHAIN;
    if let Some(crl) = crl {
        flags |= X509VerifyFlags::CRL_CHECK;
        #[cfg(feature = "openssl")]
        {
            use openssl::{ssl::SslFiletype, x509::store::X509Lookup};
            use std::io::Write;

            let mut file = tempfile::NamedTempFile::new()?;
            file.write_all(&crl.to_pem()?)?;
            let path = file.path().to_str().context("CRL path must be UTF-8")?;
            store
                .add_lookup(X509Lookup::file())?
                .load_crl_file(path, SslFiletype::PEM)?;
        }
        #[cfg(not(feature = "openssl"))]
        {
            use foreign_types::ForeignType;

            if unsafe { openssl_sys::X509_STORE_add_crl(store.as_ptr(), crl.as_ptr()) } != 1 {
                return Err(openssl::error::ErrorStack::get().into());
            }
        }
    }
    params.set_flags(flags)?;
    store.set_param(&params)?;
    Ok(store.build())
}

fn ocsp(cert: &X509Ref, issuer: &X509Ref, discovery: &mut Discovery) -> Result<Status> {
    let aia = cert.authority_info().context("missing OCSP responder")?;
    let urls = aia
        .iter()
        .filter(|a| a.method().nid() == Nid::AD_OCSP)
        .filter_map(|a| a.location().uri());
    // SHA-1 identifies the issuer in RFC 5019 requests; it does not sign the response.
    let id = || OcspCertId::from_cert(MessageDigest::sha1(), cert, issuer);
    let mut request = OcspRequest::new()?;
    request.add_id(id()?)?;
    let request = request.to_der()?;
    let expected = id()?;
    let store = issuer_store(issuer, None)?;
    let mut issuers = Stack::new()?;
    issuers.push(issuer.to_owned())?;
    discovery.obtain(Resource::Ocsp(&request), urls, |bytes| {
        let response = OcspResponse::from_der(bytes)?;
        ensure!(
            response.status() == OcspResponseStatus::SUCCESSFUL,
            "OCSP request failed"
        );
        let basic = response.basic()?;
        let flags = OcspFlag::NO_EXPLICIT;
        #[cfg(not(feature = "openssl"))]
        let flags = flags | OcspFlag::NO_INTERN;
        basic.verify(&issuers, &store, flags)?;
        let status = basic
            .find_status(&expected)
            .context("OCSP response for another certificate")?;
        let max_age = status.next_update().is_none().then_some(86400);
        status.check_validity(0, max_age)?;
        match status.status {
            OcspCertStatus::GOOD => Ok(Status::Good),
            OcspCertStatus::REVOKED => Ok(Status::Revoked),
            _ => bail!("unknown OCSP certificate status"),
        }
    })
}

fn decode_crl(bytes: &[u8]) -> Result<X509Crl> {
    let crl = X509Crl::from_der(bytes)?;
    ensure!(crl.to_der()? == bytes, "invalid or trailing CRL data");
    Ok(crl)
}

fn check_crl(cert: &X509Ref, issuer: &X509Ref, crl: &X509Crl) -> Result<Status> {
    ensure!(crl.next_update().is_some(), "CRL has no expiry");
    // OpenSSL checks the signature, validity, key usage and distribution point.
    let store = issuer_store(issuer, Some(crl))?;
    let mut ctx = X509StoreContext::new()?;
    let untrusted = Stack::new()?;
    ctx.init(&store, cert, &untrusted, |ctx| {
        if ctx.verify_cert()? {
            Ok(Ok(Status::Good))
        } else if ctx.error().as_raw() == openssl_sys::X509_V_ERR_CERT_REVOKED {
            Ok(Ok(Status::Revoked))
        } else {
            Ok(Err(anyhow::anyhow!("CRL verification: {}", ctx.error())))
        }
    })?
}

fn remote_crl(cert: &X509Ref, issuer: &X509Ref, discovery: &mut Discovery) -> Result<Status> {
    let points = cert
        .crl_distribution_points()
        .context("missing CRL distribution points")?;
    let urls = points
        .iter()
        .filter_map(|p| p.distpoint()?.fullname())
        .flat_map(|names| names.iter())
        .filter_map(|name| name.uri());
    discovery.obtain(Resource::Crl, urls, |bytes| {
        let crl = if bytes.starts_with(&[0x30]) {
            decode_crl(bytes)?
        } else {
            X509Crl::from_pem(bytes)?
        };
        check_crl(cert, issuer, &crl)
    })
}

pub(super) fn check(chain: &[X509], paths: &[PathBuf], discovery: &mut Discovery) -> Result<()> {
    let pairs = chain.array_windows::<2>();
    let mut covered = vec![false; pairs.len()];
    let mut check_local = |bytes: &[u8]| -> Result<()> {
        let crl = decode_crl(bytes)?;
        let crl_issuer = crl.issuer_name();
        for (depth, [cert, issuer]) in pairs.clone().enumerate() {
            if !crl_issuer.try_cmp(issuer.subject_name())?.is_eq() {
                continue;
            }
            match check_crl(cert, issuer, &crl) {
                Ok(Status::Revoked) => bail!("certificate revoked at depth {depth}"),
                Ok(Status::Good) => covered[depth] = true,
                Err(err) => log::debug!("unusable local CRL: {err:#}"),
            }
        }
        Ok(())
    };
    for path in paths {
        let bytes = read_public_file(path, Resource::Crl.limit())?;
        if bytes.starts_with(&[0x30]) {
            check_local(&bytes)?;
        } else {
            let blocks = pem::parse_many(bytes)?;
            ensure!(!blocks.is_empty(), "empty CRL bundle: {}", path.display());
            for block in blocks {
                ensure!(
                    block.tag() == "X509 CRL",
                    "expected X509 CRL in {}",
                    path.display()
                );
                check_local(block.contents())?;
            }
        }
    }
    for (depth, ([cert, issuer], good)) in pairs.zip(covered).enumerate() {
        if !good {
            let status = ocsp(cert, issuer, discovery)
                .or_else(|ocsp_error| {
                    remote_crl(cert, issuer, discovery)
                        .with_context(|| format!("OCSP: {ocsp_error:#}; CRL unavailable"))
                })
                .with_context(|| format!("no current revocation evidence at depth {depth}"))?;
            ensure!(
                matches!(status, Status::Good),
                "certificate revoked at depth {depth}"
            );
        }
    }
    Ok(())
}
