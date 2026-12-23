// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Endpoint, Resource};
use anyhow::Result;
use curl::easy::Easy;
use curl_sys as sys;
use std::env;

#[test]
fn public_addresses_only() -> Result<()> {
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
    ] {
        assert!(!Endpoint::allowed(ip.parse()?), "accepted {ip}");
    }
    for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
        assert!(Endpoint::allowed(ip.parse()?), "rejected {ip}");
    }
    Ok(())
}

#[test]
fn standard_ports_only() {
    for url in ["http://127.0.0.1:8080/", "https://[::1]:8443/"] {
        let err = Resource::Issuer.download(url).unwrap_err();
        assert_eq!(err.to_string(), "invalid certificate endpoint", "{url}");
    }
}

fn download(path: &str, trusted: bool) -> Result<Vec<u8>> {
    let port = env::var("TPM2SH_HTTPS_PORT")?.parse::<u16>()?;
    let url = format!("https://127.0.0.1:{port}/{path}");
    let mut easy = Easy::new();
    if trusted {
        easy.cainfo(env::var("TPM2SH_HTTPS_CERT")?)?;
    }
    Resource::Issuer.transfer(easy, &url, sys::CURLPROTO_HTTPS)
}

#[test]
#[ignore = "requires scripts/test-https.sh"]
fn trusted() -> Result<()> {
    assert_eq!(download("issuer", true)?, b"test issuer\n");
    Ok(())
}

#[test]
#[ignore = "requires scripts/test-https.sh"]
fn missing_provider() -> Result<()> {
    let err = download("issuer", true)
        .unwrap_err()
        .downcast::<curl::Error>()?;
    assert_eq!(err.code(), sys::CURLE_SSL_ENGINE_NOTFOUND);
    Ok(())
}

#[test]
#[ignore = "requires scripts/test-https.sh"]
fn untrusted() -> Result<()> {
    let err = download("issuer", false)
        .unwrap_err()
        .downcast::<curl::Error>()?;
    assert_eq!(err.code(), sys::CURLE_PEER_FAILED_VERIFICATION);
    Ok(())
}

#[test]
#[ignore = "requires scripts/test-https.sh"]
fn rejects_redirect() {
    let err = download("redirect", true).unwrap_err();
    assert_eq!(err.to_string(), "certificate endpoint returned 302");
}

#[test]
#[ignore = "requires scripts/test-https.sh"]
fn issuer_size_limit() -> Result<()> {
    assert_eq!(download("at-limit", true)?.len(), 1024 * 1024);
    let err = download("over-limit", true).unwrap_err();
    assert_eq!(
        err.to_string(),
        "certificate response exceeds 1048576 bytes"
    );
    Ok(())
}
