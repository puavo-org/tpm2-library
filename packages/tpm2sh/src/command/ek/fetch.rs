// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, bail, ensure};
use curl::{
    Version,
    easy::{Easy, HttpVersion, List, SslVersion},
};
use curl_sys as sys;
use http::Uri;
use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, Socket, Type};
use std::{
    ffi::{c_long, c_void},
    mem::offset_of,
    net::IpAddr,
    ptr,
    time::Duration,
};

#[derive(Clone, Copy)]
enum Scheme {
    Http,
    Https,
}

impl Scheme {
    const fn port(self) -> &'static u16 {
        match self {
            Self::Http => &80,
            Self::Https => &443,
        }
    }

    const fn protocol_mask(self) -> c_long {
        match self {
            Self::Http => sys::CURLPROTO_HTTP as c_long,
            Self::Https => sys::CURLPROTO_HTTPS as c_long,
        }
    }
}

struct Endpoint;

impl Endpoint {
    fn allowed(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                !addr.is_private()
                    && !addr.is_loopback()
                    && !addr.is_link_local()
                    && !addr.is_documentation()
                    && !matches!(
                        addr.octets(),
                        [0 | 224..=255, ..]
                            | [100, 64..=127, ..]
                            | [192, 0, 0, _]
                            | [192, 88, 99, _]
                            | [198, 18..=19, ..]
                    )
            }
            IpAddr::V6(addr) => {
                matches!(addr.segments(), [0x2000..=0x3fff, ..])
                    && !matches!(
                        addr.segments(),
                        [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                    )
            }
        }
    }

    extern "C" fn open(
        port: *mut c_void,
        purpose: sys::curlsocktype,
        address: *mut sys::curl_sockaddr,
    ) -> sys::curl_socket_t {
        if purpose != sys::CURLSOCKTYPE_IPCXN || address.is_null() || port.is_null() {
            return sys::CURL_SOCKET_BAD;
        }
        // SAFETY: libcurl supplies a live curl_sockaddr for the callback.
        let len = unsafe { (*address).addrlen } as usize;
        let mut storage = SockAddrStorage::zeroed();
        if len > size_of::<SockAddrStorage>() {
            return sys::CURL_SOCKET_BAD;
        }
        let Ok(addrlen) = len.try_into() else {
            return sys::CURL_SOCKET_BAD;
        };
        // SAFETY: libcurl provides addrlen bytes at the addr offset, which
        // fit in the separate, aligned storage.
        unsafe {
            ptr::copy_nonoverlapping(
                address
                    .cast::<u8>()
                    .add(offset_of!(sys::curl_sockaddr, addr)),
                ptr::from_mut(&mut storage).cast::<u8>(),
                len,
            );
        }
        // SAFETY: libcurl supplies a native sockaddr and its length.
        let sockaddr = unsafe { SockAddr::new(storage, addrlen) };
        let Some(peer) = sockaddr.as_socket() else {
            return sys::CURL_SOCKET_BAD;
        };
        // SAFETY: configure passes a static port and libcurl returns it unchanged.
        let port = unsafe { *port.cast::<u16>() };
        if sockaddr.len() != SockAddr::from(peer).len()
            || peer.port() != port
            || !Self::allowed(peer.ip())
        {
            return sys::CURL_SOCKET_BAD;
        }
        let Ok(socket) = Socket::new(Domain::for_address(peer), Type::STREAM, Some(Protocol::TCP))
        else {
            return sys::CURL_SOCKET_BAD;
        };
        // libcurl takes ownership of the socket and closes it.
        #[cfg(unix)]
        {
            std::os::fd::IntoRawFd::into_raw_fd(socket)
        }
        #[cfg(windows)]
        {
            std::os::windows::io::IntoRawSocket::into_raw_socket(socket) as sys::curl_socket_t
        }
    }

    fn check_tls_backend(version: &Version) -> Result<()> {
        let backend = version.ssl_version().context("libcurl lacks TLS support")?;
        ensure!(
            backend.starts_with("OpenSSL/") || backend.starts_with("AWS-LC/"),
            "unsupported libcurl TLS backend: {backend}"
        );
        #[cfg(all(feature = "aws-lc-fips", target_os = "linux"))]
        ensure!(
            version.version_num() >= 0x08_0e_00 && backend.starts_with("OpenSSL/3."),
            "FIPS HTTPS requires libcurl 8.14 or later with OpenSSL 3"
        );
        #[cfg(all(feature = "aws-lc-fips", not(target_os = "linux")))]
        ensure!(
            cfg!(target_os = "macos") && backend.starts_with("AWS-LC/") && openssl::fips::enabled(),
            "cannot verify FIPS mode for libcurl HTTPS"
        );
        Ok(())
    }

    fn configure(easy: &Easy, scheme: Scheme) -> Result<()> {
        let callback: sys::curl_opensocket_callback = Self::open;
        let port = ptr::from_ref(scheme.port()).cast_mut().cast::<c_void>();
        // SAFETY: the live handle receives the required C argument types.
        // libcurl only passes the static port pointer back to the callback.
        let results = unsafe {
            [
                sys::curl_easy_setopt(easy.raw(), sys::CURLOPT_PROTOCOLS, scheme.protocol_mask()),
                sys::curl_easy_setopt(easy.raw(), sys::CURLOPT_OPENSOCKETFUNCTION, callback),
                sys::curl_easy_setopt(easy.raw(), sys::CURLOPT_OPENSOCKETDATA, port),
            ]
        };
        for code in results {
            if code != sys::CURLE_OK {
                return Err(curl::Error::new(code).into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum Resource<'a> {
    Issuer,
    Crl,
    Ocsp(&'a [u8]),
}

impl Resource<'_> {
    pub(super) const fn limit(&self) -> usize {
        match self {
            Self::Crl => 16 * 1024 * 1024,
            Self::Issuer | Self::Ocsp(_) => 1024 * 1024,
        }
    }

    fn download(&self, url: &str) -> Result<Vec<u8>> {
        ensure!(url.len() <= 2048, "certificate URL too long");
        let uri = url.parse::<Uri>()?;
        let authority = uri.authority().context("missing certificate host")?;
        let scheme = match uri.scheme_str() {
            Some("http") => Scheme::Http,
            Some("https") => Scheme::Https,
            _ => bail!("expected an HTTP or HTTPS certificate URL"),
        };
        ensure!(
            !authority.as_str().contains('@')
                && authority.port_u16().is_none_or(|p| p == *scheme.port()),
            "invalid certificate endpoint"
        );
        let easy = Easy::new();
        Endpoint::configure(&easy, scheme)?;
        self.transfer(easy, url, scheme)
    }

    fn transfer(&self, mut easy: Easy, url: &str, scheme: Scheme) -> Result<Vec<u8>> {
        let version = Version::get();
        ensure!(
            version.feature_async_dns(),
            "libcurl requires asynchronous DNS"
        );
        if let Scheme::Https = scheme {
            Endpoint::check_tls_backend(&version)?;
            #[cfg(all(feature = "aws-lc-fips", target_os = "linux"))]
            easy.ssl_engine("fips:fips=yes")
                .context("cannot select the OpenSSL FIPS provider for HTTPS")?;
            easy.ssl_verify_peer(true)?;
            easy.ssl_verify_host(true)?;
            easy.ssl_version(SslVersion::Tlsv12)?;
            #[cfg(any(target_os = "macos", windows))]
            easy.ssl_options(curl::easy::SslOpt::new().native_ca(true))?;
        }

        easy.url(url)?;
        easy.proxy("")?;
        easy.follow_location(false)?;
        easy.http_version(HttpVersion::V11)?;
        easy.connect_timeout(Duration::from_secs(3))?;
        easy.timeout(Duration::from_secs(8))?;
        easy.useragent(concat!("tpm2sh/", env!("CARGO_PKG_VERSION")))?;
        if let Self::Ocsp(body) = self {
            let mut headers = List::new();
            headers.append("Content-Type: application/ocsp-request")?;
            headers.append("Accept: application/ocsp-response")?;
            easy.http_headers(headers)?;
            easy.post_fields_copy(body)?;
        }

        let limit = self.limit();
        let mut body = Vec::new();
        let mut oversized = false;
        let result = {
            let mut transfer = easy.transfer();
            transfer.write_function(|chunk| {
                if chunk.len() > limit - body.len() {
                    oversized = true;
                    return Ok(0);
                }
                body.extend_from_slice(chunk);
                Ok(chunk.len())
            })?;
            transfer.perform()
        };
        ensure!(!oversized, "certificate response exceeds {limit} bytes");
        result?;
        let status = easy.response_code()?;
        ensure!(status == 200, "certificate endpoint returned {status}");
        Ok(body)
    }
}

pub(super) struct Discovery {
    offline: bool,
    remaining: usize,
}

impl Discovery {
    pub fn new(offline: bool) -> Self {
        Self {
            offline,
            remaining: 12,
        }
    }
    pub fn obtain<'a, T>(
        &mut self,
        resource: Resource<'_>,
        urls: impl Iterator<Item = &'a str>,
        verify: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            !self.offline,
            "certificate downloads disabled in offline mode"
        );
        let mut last = None;
        for url in urls.take(4) {
            ensure!(self.remaining > 0, "certificate request limit exceeded");
            self.remaining -= 1;
            match resource.download(url).and_then(|bytes| verify(&bytes)) {
                Ok(value) => return Ok(value),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no usable certificate endpoint")))
    }
}
