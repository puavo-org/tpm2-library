// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::io::read_public_file;
use anyhow::{Context, Result, bail, ensure};
use openssl::sha::Sha256;
use std::{
    fs,
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use ureq::{
    Agent,
    config::Config,
    http::Uri,
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};

#[derive(Debug)]
struct PublicResolver;

impl PublicResolver {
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
}

impl Resolver for PublicResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addresses = DefaultResolver::default().resolve(uri, config, timeout)?;
        if addresses.iter().any(|addr| !Self::allowed(addr.ip())) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "non-public certificate endpoint",
            )
            .into());
        }
        Ok(addresses)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Resource<'a> {
    Issuer,
    Crl,
    Ocsp(&'a [u8]),
}

impl Resource<'_> {
    fn cache_path(&self, directory: &Path, url: &str) -> PathBuf {
        let mut hash = Sha256::new();
        hash.update(url.as_bytes());
        let kind = match self {
            Self::Issuer => "issuer",
            Self::Crl => "crl",
            Self::Ocsp(request) => {
                hash.update(request);
                "ocsp"
            }
        };
        directory.join(format!("{kind}-{}", hex::encode(hash.finish())))
    }

    pub(super) const fn limit(&self) -> usize {
        match self {
            Self::Crl => 16 * 1024 * 1024,
            Self::Issuer | Self::Ocsp(_) => 1024 * 1024,
        }
    }

    fn download(&self, agent: &Agent, url: &str) -> Result<Vec<u8>> {
        ensure!(url.len() <= 2048, "certificate URL too long");
        let uri = url.parse::<Uri>()?;
        let authority = uri.authority().context("missing certificate host")?;
        let port = match uri.scheme_str() {
            Some("http") => 80,
            Some("https") => 443,
            _ => bail!("expected an HTTP or HTTPS certificate URL"),
        };
        ensure!(
            !authority.as_str().contains('@') && authority.port_u16().unwrap_or(port) == port,
            "invalid certificate endpoint"
        );
        let mut response = match self {
            Self::Ocsp(body) => agent
                .post(uri)
                .header("Content-Type", "application/ocsp-request")
                .header("Accept", "application/ocsp-response")
                .send(*body)?,
            _ => agent.get(uri).call()?,
        };
        ensure!(
            response.status() == 200,
            "certificate endpoint returned {}",
            response.status()
        );
        Ok(response
            .body_mut()
            .with_config()
            .limit(self.limit() as u64)
            .read_to_vec()?)
    }
}

pub(super) struct Discovery {
    agent: Option<Agent>,
    cache: Option<PathBuf>,
    remaining: usize,
    pending: Vec<(PathBuf, Vec<u8>)>,
}

impl Discovery {
    pub fn new(offline: bool) -> Self {
        let agent = (!offline).then(|| {
            let config = Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .timeout_global(Some(Duration::from_secs(8)))
                .timeout_resolve(Some(Duration::from_secs(3)))
                .build();
            Agent::with_parts(config, DefaultConnector::default(), PublicResolver)
        });
        Self {
            agent,
            cache: dirs::cache_dir().map(|dir| dir.join("tpm2sh/ek")),
            remaining: 12,
            pending: Vec::new(),
        }
    }

    fn save(path: &Path, data: &[u8]) -> Result<()> {
        let dir = path.parent().context("missing EK cache directory")?;
        fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(data)?;
        file.persist(path)?;
        Ok(())
    }

    // Do not persist issuers until the chain terminates at a configured root.
    pub fn save_issuers(&mut self) {
        for (path, bytes) in self.pending.drain(..) {
            if let Err(err) = Self::save(&path, &bytes) {
                log::warn!("cannot cache EK issuer: {err:#}");
            }
        }
    }

    pub fn obtain<'a, T>(
        &mut self,
        resource: Resource<'_>,
        urls: impl Iterator<Item = &'a str>,
        verify: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let mut last = None;
        let mut sources = Vec::new();
        for url in urls.take(4) {
            let path = self.cache.as_ref().map(|dir| resource.cache_path(dir, url));
            if let Some(path) = &path
                && path.try_exists()?
            {
                match read_public_file(path, resource.limit()).and_then(|bytes| verify(&bytes)) {
                    Ok(value) => return Ok(value),
                    Err(err) => last = Some(err),
                }
            }
            sources.push((url, path));
        }
        if let Some(agent) = &self.agent {
            for (url, path) in sources {
                ensure!(self.remaining > 0, "certificate request limit exceeded");
                self.remaining -= 1;
                match resource
                    .download(agent, url)
                    .and_then(|bytes| Ok((verify(&bytes)?, bytes)))
                {
                    Ok((value, bytes)) => {
                        if let Some(path) = path {
                            if matches!(resource, Resource::Issuer) {
                                self.pending.push((path, bytes));
                            } else if let Err(err) = Self::save(&path, &bytes) {
                                log::warn!("cannot cache EK verification data: {err:#}");
                            }
                        }
                        return Ok(value);
                    }
                    Err(err) => last = Some(err),
                }
            }
        }
        Err(last
            .unwrap_or_else(|| anyhow::anyhow!("no usable certificate endpoint or cached data")))
    }
}
