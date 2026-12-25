// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(all(
    feature = "openpgp",
    any(not(feature = "openssl"), feature = "aws-lc", feature = "aws-lc-fips")
))]
compile_error!("the openpgp feature requires the openssl backend without aws-lc or aws-lc-fips");
use std::{env, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    if cfg!(any(feature = "aws-lc", feature = "aws-lc-fips")) {
        println!("cargo:rustc-link-arg=-Wl,--exclude-libs,ALL");
    }

    for name in ["LIBCURL_STATIC", "LIBCURL_DYNAMIC", "PKG_CONFIG_ALL_STATIC"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    assert!(
        env::var_os("DEP_CURL_STATIC").is_none()
            && env::var_os("LIBCURL_STATIC").is_none()
            && (env::var_os("PKG_CONFIG_ALL_STATIC").is_none()
                || env::var_os("LIBCURL_DYNAMIC").is_some()),
        "Linux requires shared libcurl; install the OpenSSL-backed libcurl development files"
    );
    let libdir = pkg_config::get_variable("libcurl", "libdir")
        .expect("pkg-config must locate the OpenSSL-backed libcurl installation");
    assert!(
        Path::new(&libdir).join("libcurl.so").is_file(),
        "shared libcurl not found in {libdir}"
    );
}
