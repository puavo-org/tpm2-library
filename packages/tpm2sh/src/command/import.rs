// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

#[cfg(feature = "openssl")]
mod openpgp;

use crate::{
    cli::Task,
    command::common::{ObjectAuth, configure_public_template},
    command::policy::{ObjectPolicy, PlainPolicy},
    command::wrap::OuterWrap,
    error::device_err,
    io::{MAX_KEY_INPUT, read_binary, trim_stdin_text, write_key_data, write_object},
    task::TaskContext,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use argh::FromArgs;
use openssl::{
    pkey::{Id, PKey, Private},
    symm::Cipher,
};
use std::path::PathBuf;
use tpm2_crypto::{
    TpmEccExternalKey, TpmExternalKey, TpmHash, TpmPublicTemplate, TpmRsaExternalKey, tpm_make_name,
};
use tpm2_protocol::data::{
    Tpm2bAuth, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bName, Tpm2bPrivate, Tpm2bPublic,
    Tpm2bPublicKeyRsa, Tpm2bSensitive, TpmAlgId, TpmCc, TpmEccCurve, TpmaObject, TpmsEccParms,
    TpmsEccPoint, TpmsRsaParms, TpmtPublic, TpmtSensitive, TpmuPublicId, TpmuPublicParms,
    TpmuSensitiveComposite, TpmuSymKeyBits,
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};
use zeroize::{Zeroize, Zeroizing};

/// Import a private key.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "import",
    usage = "[options] <parent> [<algorithm>]",
    help_triggers("-h", "--help", "help")
)]
pub struct Import {
    /// parent handle (8 hex digits)
    #[argh(positional)]
    parent: crate::handle::ObjectHandle,

    /// key template, e.g. rsa-2048:sha256:rsassa
    #[argh(positional)]
    pub algorithm: Option<TpmPublicTemplate>,

    /// write a loadable TPMKey (default: importable)
    #[argh(switch)]
    pub loadable: bool,

    /// TPMKey description
    #[argh(option)]
    pub description: Option<String>,

    /// PEM or OpenPGP input file (default: stdin)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// full fingerprint of an OpenPGP v4 signing, encryption or authentication subkey
    #[argh(
        option,
        arg_name = "fingerprint",
        from_str_fn(Import::parse_fingerprint)
    )]
    subkey: Option<[u8; 20]>,

    #[cfg(feature = "openssl")]
    /// read the encrypted OpenPGP backup passphrase from a command
    #[argh(option, arg_name = "command")]
    passphrase_cmd: Option<tpm2_cli::SecretCommand>,

    /// PEM output file (default: stdout)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,

    /// read the object password from a command instead of stdin
    #[argh(option, arg_name = "command")]
    password_cmd: Option<tpm2_cli::SecretCommand>,

    /// object password encoding: text (default) or hex
    #[argh(option, arg_name = "format")]
    password_format: Option<crate::command::common::PasswordFormat>,

    /// set an empty object password
    #[argh(switch)]
    no_password: bool,

    /// policy mode: only (default), or-password (allow either)
    #[argh(option, arg_name = "mode")]
    policy_mode: Option<crate::command::common::PolicyMode>,

    /// policy expression (repeat for AND)
    #[argh(option)]
    policy: Vec<PlainPolicy>,

    /// enable dictionary attack protection
    #[argh(switch)]
    pub lock: bool,
}

enum ImportKeyShape {
    Rsa(tpm2_protocol::basic::TpmUint16),
    Ecc(TpmEccCurve),
}

#[derive(PartialEq, Eq)]
enum ImportFormat {
    Pem,
    OpenPgp,
}

impl ImportFormat {
    const PRIVATE_ARMOR: &[u8] = b"-----BEGIN PGP PRIVATE KEY BLOCK-----";

    fn detect(input: &[u8]) -> Self {
        let text = input.trim_ascii_start();
        if text.starts_with(Self::PRIVATE_ARMOR)
            || text.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----")
        {
            return Self::OpenPgp;
        }
        #[cfg(feature = "openssl")]
        if tpm2_cli::openpgp::Certificate::starts_with_key(input) {
            return Self::OpenPgp;
        }
        Self::Pem
    }
}

pub(crate) struct PreparedImport<'a> {
    options: &'a Import,
    public: TpmtPublic,
    sensitive: Tpm2bSensitive,
    format: ImportFormat,
}

impl Task for Import {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.subkey.is_none() || cfg!(feature = "openssl"),
            "OpenPGP import requires the OpenSSL backend"
        );
        #[cfg(feature = "openssl")]
        ensure!(
            self.passphrase_cmd.is_none() || self.subkey.is_some(),
            "--passphrase-cmd requires --subkey"
        );
        self.object_auth()?.validate(
            self.password_cmd.as_ref(),
            self.password_format,
            self.input.is_none(),
        )
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        is_tty: bool,
    ) -> Result<()> {
        self.prepare()?.run(context, writer, is_tty)
    }
}

impl Task for PreparedImport<'_> {
    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let options = self.options;
        let (device, task_state) = context.parts()?;
        let parent = options.parent.into();
        let (parent_handle, name_alg, auth) =
            task_state.resolve_auth(device, parent, TpmCc::Import)?;

        let mut public = self.public.clone();
        if self.format == ImportFormat::Pem && options.algorithm.is_none() {
            public.name_alg = TpmHash::try_from(name_alg)?.into();
        }
        ensure!(
            self.sensitive.auth_value.len() <= TpmHash::try_from(public.name_alg)?.size(),
            "password exceeds the object's Name digest size"
        );
        let policy = ObjectPolicy::plain(
            options.policy.iter().map(Ok),
            task_state,
            device,
            public.name_alg,
        )?;
        public.auth_policy = policy.digest;
        let object_name = tpm_make_name(&public)?;
        let (parent_public, _) = device.read_public(parent_handle).map_err(device_err)?;
        let (duplicate, in_sym_seed) =
            Import::build_import_blob(&parent_public, &self.sensitive, &object_name)?;
        let public = Tpm2bPublic { inner: public };
        let file = if options.loadable {
            let load = task_state.import_key(
                device,
                parent_handle,
                public,
                duplicate,
                &in_sym_seed,
                &auth,
            )?;
            TpmKeyFile::from_parts(
                TpmKeyType::Loadable,
                parent,
                &load.in_public,
                &load.in_private,
                None,
            )?
        } else {
            TpmKeyFile::from_parts(
                TpmKeyType::Importable,
                parent,
                &public,
                &duplicate,
                Some(&in_sym_seed),
            )?
        }
        .with_empty_auth(self.sensitive.auth_value.is_empty())
        .with_policy(policy.common)
        .with_auth_policy(policy.paths)
        .with_description(options.description.clone());
        write_key_data(writer, &file, options.output.as_deref())
    }
}

impl Import {
    fn parent_cipher(parent_public: &TpmtPublic) -> Result<Cipher> {
        let sym_def = match &parent_public.parameters {
            TpmuPublicParms::Rsa(parms) => &parms.symmetric,
            TpmuPublicParms::Ecc(parms) => &parms.symmetric,
            _ => return Err(anyhow!("invalid parent key type")),
        };

        match sym_def.key_bits {
            TpmuSymKeyBits::Aes(bits) if bits.value() == 128 => Ok(Cipher::aes_128_cfb128()),
            TpmuSymKeyBits::Aes(bits) if bits.value() == 256 => Ok(Cipher::aes_256_cfb128()),
            _ => Err(anyhow!("invalid parent key type")),
        }
    }

    fn build_import_blob(
        parent: &TpmtPublic,
        sensitive: &Tpm2bSensitive,
        object_name: &Tpm2bName,
    ) -> Result<(Tpm2bPrivate, Tpm2bEncryptedSecret)> {
        let cipher = Self::parent_cipher(parent)?;
        let hash = TpmHash::try_from(parent.name_alg)?;
        let plaintext = write_object(sensitive)?;
        let (mut seed, in_sym_seed) = match parent.object_type {
            TpmAlgId::Rsa => TpmRsaExternalKey::try_from(parent)?.to_seed(hash)?,
            TpmAlgId::Ecc => TpmEccExternalKey::try_from(parent)?.to_seed(hash)?,
            _ => return Err(anyhow!("invalid parent key type")),
        };

        let duplicate = OuterWrap { hash, cipher }.protect_private(&seed, object_name, &plaintext);
        seed.as_mut().zeroize();
        Ok((duplicate?, in_sym_seed))
    }

    fn object_auth(&self) -> Result<ObjectAuth> {
        ObjectAuth::new(
            self.policy.iter().map(|p| p.requires_password),
            self.no_password,
            self.policy_mode,
        )
    }

    fn parse_fingerprint(text: &str) -> Result<[u8; 20], String> {
        hex::FromHex::from_hex(text)
            .map_err(|_| "expected a full 40-digit OpenPGP v4 fingerprint".to_owned())
    }

    pub(crate) fn prepare(&self) -> Result<PreparedImport<'_>> {
        let limit = MAX_KEY_INPUT + if self.input.is_none() { 2 } else { 0 };
        let mut input = read_binary(self.input.as_deref(), limit)?;
        let mut format = ImportFormat::detect(&input);
        if format == ImportFormat::Pem && self.input.is_none() {
            trim_stdin_text(&mut input);
            format = ImportFormat::detect(&input);
        }
        ensure!(
            input.len() <= MAX_KEY_INPUT,
            "input exceeds {MAX_KEY_INPUT} bytes"
        );
        let (key, template) = match format {
            ImportFormat::Pem => {
                ensure!(
                    self.subkey.is_none(),
                    "--subkey requires an OpenPGP secret-key backup"
                );
                (Self::parse_pem(&input)?, None)
            }
            #[cfg(feature = "openssl")]
            ImportFormat::OpenPgp => {
                let (key, template) = self.parse_openpgp(&input)?;
                (key, Some(template))
            }
            #[cfg(not(feature = "openssl"))]
            ImportFormat::OpenPgp => {
                bail!("OpenPGP import requires the OpenSSL backend")
            }
        };
        drop(input);

        let auth = self.object_auth()?;
        let (public, mut sensitive) = self.prepare_key(&key, template, auth)?;
        drop(key);
        let limit = if format == ImportFormat::Pem && self.algorithm.is_none() {
            tpm2_protocol::constant::MAX_DIGEST_SIZE
        } else {
            TpmHash::try_from(public.name_alg)?.size()
        };
        sensitive.auth_value =
            auth.read(self.password_cmd.as_ref(), self.password_format, limit)?;
        Ok(PreparedImport {
            options: self,
            public,
            sensitive,
            format,
        })
    }

    fn parse_pem(input: &[u8]) -> Result<PKey<Private>> {
        let blocks = pem::parse_many(input).map_err(|_| anyhow!("invalid PEM input"))?;
        // Scrub every decoded block, including unused keys in a PEM bundle.
        let mut der = None;
        for block in blocks {
            let supported = matches!(
                block.tag(),
                "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
            );
            let contents = Zeroizing::new(block.into_contents());
            if supported && der.is_none() {
                der = Some(contents);
            }
        }
        let der = der.ok_or_else(|| anyhow!("no supported private key found in PEM"))?;
        PKey::private_key_from_der(&der).context("invalid DER private key")
    }

    fn prepare_key(
        &self,
        key: &PKey<Private>,
        template: Option<TpmPublicTemplate>,
        auth: ObjectAuth,
    ) -> Result<(TpmtPublic, Tpm2bSensitive)> {
        let resolve = |shape| -> Result<_> {
            let template = match template {
                Some(template) => template,
                None => self.resolve_pem_template(shape)?,
            };
            let attributes = auth.attributes(self.lock) | template.usage_attributes();
            Ok(configure_public_template(
                &template,
                attributes,
                template.auth_policy(),
            ))
        };
        let ec_ids = [
            Id::EC,
            #[cfg(feature = "openssl")]
            Id::SM2,
        ];
        let (public, sensitive_type, sensitive) = match key.id() {
            Id::RSA | Id::RSA_PSS => {
                let (key, private) = TpmRsaExternalKey::from_private_key(key.rsa()?.as_ref())?;
                let template = resolve(ImportKeyShape::Rsa(key.key_bits()))?;
                (
                    key.to_public(&template),
                    TpmAlgId::Rsa,
                    TpmuSensitiveComposite::Rsa(private.as_ref().try_into()?),
                )
            }
            id if ec_ids.contains(&id) => {
                let (key, private) = TpmEccExternalKey::from_private_key(key.ec_key()?.as_ref())?;
                let template = resolve(ImportKeyShape::Ecc(key.curve().into()))?;
                (
                    key.to_public(&template),
                    TpmAlgId::Ecc,
                    TpmuSensitiveComposite::Ecc(private.as_ref().try_into()?),
                )
            }
            _ => bail!("expected an RSA or EC private key"),
        };
        Ok((
            public,
            Tpm2bSensitive::from(TpmtSensitive {
                sensitive_type,
                auth_value: Tpm2bAuth::default(),
                seed_value: Tpm2bDigest::default(),
                sensitive,
            }),
        ))
    }

    fn resolve_pem_template(&self, shape: ImportKeyShape) -> Result<TpmPublicTemplate> {
        Ok(if let Some(template) = &self.algorithm {
            match (shape, template.public_parms()) {
                (ImportKeyShape::Rsa(bits), TpmuPublicParms::Rsa(parms)) => ensure!(
                    parms.key_bits == bits,
                    "algorithm size does not match imported key"
                ),
                (ImportKeyShape::Ecc(curve), TpmuPublicParms::Ecc(parms)) => ensure!(
                    parms.curve_id == curve,
                    "algorithm curve does not match imported key"
                ),
                _ => bail!("algorithm type does not match imported key"),
            }
            template.clone()
        } else {
            let (id, parms) = match shape {
                ImportKeyShape::Rsa(key_bits) => (
                    TpmuPublicId::Rsa(Tpm2bPublicKeyRsa::default()),
                    TpmuPublicParms::Rsa(TpmsRsaParms {
                        key_bits,
                        ..Default::default()
                    }),
                ),
                ImportKeyShape::Ecc(curve_id) => (
                    TpmuPublicId::Ecc(TpmsEccPoint::default()),
                    TpmuPublicParms::Ecc(TpmsEccParms {
                        curve_id,
                        ..Default::default()
                    }),
                ),
            };
            TpmPublicTemplate::new()
                .with_public(id, parms)?
                .with_object_attributes(TpmaObject::SIGN_ENCRYPT | TpmaObject::DECRYPT)
        })
    }
}
