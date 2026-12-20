// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    EndorsementKey,
    fetch::{Discovery, Resource},
    status,
};
use anyhow::{Context, Result, ensure};
use openssl::{
    asn1::Asn1Time,
    nid::Nid,
    stack::Stack,
    x509::{
        X509, X509Ref, X509StoreContext, X509VerifyResult,
        store::{X509Store, X509StoreBuilder},
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
};

const MAX_ISSUERS: i32 = 8;

pub(super) struct Trust {
    roots: X509Store,
    issuers: Stack<X509>,
    crls: Vec<PathBuf>,
}

impl Trust {
    pub fn load(directory: &Path) -> Result<Self> {
        let mut roots = X509StoreBuilder::new()?;
        let mut params = X509VerifyParam::new()?;
        #[cfg(feature = "openssl")]
        params.set_auth_level(2);
        params.set_depth(MAX_ISSUERS);
        params.set_flags(X509VerifyFlags::X509_STRICT | X509VerifyFlags::CHECK_SS_SIGNATURE)?;
        roots.set_param(&params)?;
        let files = |name: &str| -> Result<Vec<PathBuf>> {
            let path = directory.join(name);
            let mut files = Vec::new();
            if path.try_exists()? {
                for entry in
                    fs::read_dir(&path).with_context(|| format!("reading {}", path.display()))?
                {
                    let entry = entry?;
                    if entry.file_type()?.is_file() {
                        files.push(entry.path());
                    }
                }
            }
            Ok(files)
        };
        let anchors = files("roots")?;
        ensure!(
            !anchors.is_empty(),
            "no manufacturer roots in {}",
            directory.join("roots").display()
        );
        for path in anchors {
            for root in EndorsementKey::authorities(&path)
                .with_context(|| format!("invalid root file {}", path.display()))?
            {
                roots.add_cert(root)?;
            }
        }
        let mut issuers = Stack::new()?;
        for path in files("issuers")? {
            for cert in EndorsementKey::authorities(&path)
                .with_context(|| format!("invalid issuer file {}", path.display()))?
            {
                issuers.push(cert)?;
            }
        }
        Ok(Self {
            roots: roots.build(),
            issuers,
            crls: files("crls")?,
        })
    }

    pub fn verify(mut self, cert: &X509Ref, offline: bool) -> Result<()> {
        enum Step {
            Verified(Vec<X509>),
            MissingIssuer(X509),
        }
        let mut discovery = Discovery::new(offline);
        let mut ctx = X509StoreContext::new()?;
        let mut fetched = 0;
        let chain = loop {
            let step = ctx.init(&self.roots, cert, &self.issuers, |ctx| {
                if ctx.verify_cert()? {
                    return Ok(EndorsementKey::verify_issuers(ctx.chain()).map(Step::Verified));
                }
                if matches!(
                    ctx.error().as_raw(),
                    openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
                        | openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
                ) && let Some(child) = ctx.current_cert()
                {
                    return Ok(Ok(Step::MissingIssuer(child.to_owned())));
                }
                Ok(Err(anyhow::anyhow!(
                    "EK certificate chain at depth {}: {}",
                    ctx.error_depth(),
                    ctx.error()
                )))
            })??;
            let child = match step {
                Step::Verified(chain) => break chain,
                Step::MissingIssuer(child) => child,
            };
            ensure!(fetched < MAX_ISSUERS, "EK issuer limit exceeded");
            let aia = child
                .authority_info()
                .context("missing EK issuer; no authority information access")?;
            let urls = aia
                .iter()
                .filter(|a| a.method().nid() == Nid::AD_CA_ISSUERS)
                .filter_map(|a| a.location().uri());
            let issuer = discovery
                .obtain(Resource::Issuer, urls, |bytes| {
                    let issuer = EndorsementKey::certificate(bytes)?;
                    let key = issuer.public_key()?;
                    let now = Asn1Time::days_from_now(0)?;
                    ensure!(
                        issuer.issued(&child) == X509VerifyResult::OK && child.verify(&key)?,
                        "wrong EK issuer"
                    );
                    ensure!(
                        issuer.not_before() <= now && issuer.not_after() >= now,
                        "EK issuer not current"
                    );
                    ensure!(
                        issuer.issued(&issuer) != X509VerifyResult::OK,
                        "provision the manufacturer root in roots/"
                    );
                    Ok(issuer)
                })
                .context("missing EK issuer; provision it in issuers/")?;
            self.issuers.push(issuer)?;
            fetched += 1;
        };
        discovery.save_issuers();
        status::check(&chain, &self.crls, &mut discovery)
    }
}
