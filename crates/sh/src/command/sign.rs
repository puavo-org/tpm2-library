// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    cli::Task,
    command::common::{HexInput, check_digest_size},
    handle::ObjectHandle,
    io::write_binary,
    task::TaskContext,
};
use anyhow::{Context, Result, bail, ensure};
use argh::FromArgs;
use openssl::{bn::BigNum, ecdsa::EcdsaSig};
use std::{
    borrow::Cow,
    fs::File,
    io::{self, Read, Write},
    path::PathBuf,
    str::FromStr,
    sync::atomic::Ordering,
};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    constant::MAX_DIGEST_SIZE,
    data::{
        Tpm2bDigest, TpmAlgId, TpmCc, TpmRh, TpmSt, TpmaObject, TpmsSchemeHash, TpmtPublic,
        TpmtSigScheme, TpmtSignature, TpmtTkHashcheck, TpmuAsymScheme, TpmuPublicParms,
        TpmuSigScheme, TpmuSignature,
    },
    frame::{TpmSignCommand, TpmSignResponse},
};
use zeroize::Zeroizing;

/// Sign a message or a digest.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "sign",
    usage = "[options] [-I <file> | --digest <hex>] <key>",
    help_triggers("-h", "--help", "help")
)]
pub struct Sign {
    /// unrestricted RSA or ECC signing key handle
    #[argh(positional)]
    key: ObjectHandle,

    /// hash:scheme for keys without a fixed scheme
    #[argh(option)]
    scheme: Option<Scheme>,

    /// message file (default: stdin)
    #[argh(option, short = 'I')]
    input: Option<PathBuf>,

    /// precomputed digest instead of a message
    #[argh(option, arg_name = "hex")]
    digest: Option<HexInput<MAX_DIGEST_SIZE>>,

    /// signature file (default: redirected stdout)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    Rsassa(TpmHash),
    Rsapss(TpmHash),
    Ecdsa(TpmHash),
}

impl FromStr for Scheme {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (hash, scheme) = value.split_once(':').context("expected hash:scheme")?;
        let hash = hash.parse().context("invalid signing hash")?;
        match scheme {
            "rsassa" => Ok(Self::Rsassa(hash)),
            "rsapss" => Ok(Self::Rsapss(hash)),
            "ecdsa" => Ok(Self::Ecdsa(hash)),
            _ => bail!("expected rsassa, rsapss or ecdsa"),
        }
    }
}

impl Sign {
    fn scheme(&self, public: &TpmtPublic) -> Result<Scheme> {
        let attributes = public.object_attributes;
        ensure!(
            attributes.contains(TpmaObject::SIGN_ENCRYPT)
                && !attributes.contains(TpmaObject::RESTRICTED),
            "expected an unrestricted signing key"
        );
        let (algorithm, details) = match public.parameters {
            TpmuPublicParms::Rsa(p) => (p.scheme.scheme, p.scheme.details),
            TpmuPublicParms::Ecc(p) => (p.scheme.scheme, p.scheme.details),
            _ => bail!("expected an RSA or ECC key"),
        };
        let scheme = match (algorithm, details) {
            (TpmAlgId::Null, TpmuAsymScheme::Null) => self
                .scheme
                .context("NULL-scheme key requires --scheme hash:scheme")?,
            (_, TpmuAsymScheme::Hash(hash)) => {
                ensure!(self.scheme.is_none(), "key has a fixed signing scheme");
                Scheme::new(algorithm, hash.hash_alg.try_into()?)?
            }
            _ => bail!("unsupported signing scheme"),
        };
        ensure!(
            matches!(
                (public.object_type, scheme),
                (TpmAlgId::Rsa, Scheme::Rsassa(_) | Scheme::Rsapss(_))
                    | (TpmAlgId::Ecc, Scheme::Ecdsa(_))
            ),
            "unsupported signing scheme for this key"
        );
        Ok(scheme)
    }

    fn digest(&self, hash: TpmHash) -> Result<Tpm2bDigest> {
        if let Some(digest) = self.digest.as_deref() {
            check_digest_size(digest, hash)?;
            return Ok(Tpm2bDigest::try_from(digest)?);
        }
        let reader: &mut dyn Read = match &self.input {
            Some(path) => {
                &mut File::open(path).with_context(|| format!("opening {}", path.display()))?
            }
            None => &mut io::stdin().lock(),
        };
        let mut hasher = hash.hasher()?;
        let mut buffer = Zeroizing::new([0; 8192]);
        while !crate::TEARDOWN.load(Ordering::Relaxed) {
            match reader.read(&mut *buffer) {
                Ok(0) => return Ok(hasher.finish()?),
                Ok(n) => hasher.update(&buffer[..n])?,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err.into()),
            }
        }
        bail!("signing interrupted")
    }
}

impl Task for Sign {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.digest.is_none() || self.input.is_none(),
            "--digest and --input are mutually exclusive"
        );
        let Some(digest) = self.digest.as_deref() else {
            return Ok(());
        };
        ensure!(!digest.is_empty(), "empty --digest");
        if let Some(scheme) = self.scheme {
            check_digest_size(digest, scheme.hash())?;
        }
        Ok(())
    }

    fn requires_redirected_stdout(&self) -> bool {
        self.output.is_none()
    }

    fn run(&self, context: &mut TaskContext, writer: &mut dyn Write, _: bool) -> Result<()> {
        let (device, state) = context.parts()?;
        let (key, (scheme, digest), auth) =
            state.resolve_auth_with(device, self.key.into(), TpmCc::Sign, |public| {
                let scheme = self.scheme(public)?;
                Ok((scheme, self.digest(scheme.hash())?))
            })?;
        let command = TpmSignCommand {
            handles: [key],
            digest,
            in_scheme: scheme.into(),
            validation: TpmtTkHashcheck {
                tag: TpmSt::HashCheck,
                hierarchy: TpmRh::Null,
                digest: Tpm2bDigest::default(),
            },
        };
        let response = state
            .execute(device, &command, Some(&auth))?
            .unmarshal::<TpmSignResponse>()?;
        let bytes = scheme.signature(&response.signature)?;
        write_binary(writer, self.output.as_deref(), &bytes)
    }
}

impl From<Scheme> for TpmtSigScheme {
    fn from(scheme: Scheme) -> Self {
        Self {
            scheme: scheme.algorithm(),
            details: TpmuSigScheme::Hash(TpmsSchemeHash {
                hash_alg: scheme.hash().into(),
            }),
        }
    }
}

impl Scheme {
    pub fn new(algorithm: TpmAlgId, hash: TpmHash) -> Result<Self> {
        match algorithm {
            TpmAlgId::Rsassa => Ok(Self::Rsassa(hash)),
            TpmAlgId::Rsapss => Ok(Self::Rsapss(hash)),
            TpmAlgId::Ecdsa => Ok(Self::Ecdsa(hash)),
            _ => bail!("unsupported signing scheme"),
        }
    }

    pub fn hash(self) -> TpmHash {
        match self {
            Self::Rsassa(hash) | Self::Rsapss(hash) | Self::Ecdsa(hash) => hash,
        }
    }

    pub(crate) fn algorithm(self) -> TpmAlgId {
        match self {
            Self::Rsassa(_) => TpmAlgId::Rsassa,
            Self::Rsapss(_) => TpmAlgId::Rsapss,
            Self::Ecdsa(_) => TpmAlgId::Ecdsa,
        }
    }
    pub fn signature(self, signature: &TpmtSignature) -> Result<Cow<'_, [u8]>> {
        ensure!(
            signature.sig_alg == self.algorithm(),
            "unexpected signature scheme"
        );
        let hash_alg = self.hash().into();
        match (self, &signature.signature) {
            (Self::Rsassa(_), TpmuSignature::Rsassa(s))
            | (Self::Rsapss(_), TpmuSignature::Rsapss(s))
                if s.hash == hash_alg =>
            {
                ensure!(!s.sig.is_empty(), "empty RSA signature");
                Ok(Cow::Borrowed(s.sig.as_ref()))
            }
            (Self::Ecdsa(_), TpmuSignature::Ecdsa(s)) if s.hash == hash_alg => {
                let r = BigNum::from_slice(&s.signature_r)?;
                let s = BigNum::from_slice(&s.signature_s)?;
                ensure!(
                    r.num_bits() > 0 && s.num_bits() > 0,
                    "invalid ECDSA signature"
                );
                Ok(Cow::Owned(
                    EcdsaSig::from_private_components(r, s)?.to_der()?,
                ))
            }
            _ => bail!("unexpected TPM signature"),
        }
    }
}
