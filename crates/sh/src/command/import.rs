// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use crate::{
    cli::Task,
    command::common::{Password, SensitiveArea, default_symmetric, parse_import_attributes},
    command::policy::{ObjectPolicy, PlainPolicy},
    command::wrap::OuterWrap,
    error::device_err,
    io::{read_key_input, write_key_data, write_object},
    task::TaskContext,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use argh::FromArgs;
use openssl::{
    pkey::{Id, PKey},
    symm::Cipher,
};
use std::path::PathBuf;
use tpm2_crypto::{
    TpmEccExternalKey, TpmExternalKey, TpmHash, TpmPublicTemplate, TpmRsaExternalKey, tpm_make_name,
};
use tpm2_protocol::data::{
    Tpm2bAuth, Tpm2bEncryptedSecret, Tpm2bName, Tpm2bPrivate, Tpm2bPublic, Tpm2bPublicKeyRsa,
    Tpm2bSensitive, TpmAlgId, TpmCc, TpmEccCurve, TpmaObject, TpmsEccParms, TpmsEccPoint,
    TpmsRsaParms, TpmtPublic, TpmtSensitive, TpmtSymDefObject, TpmuPublicId, TpmuPublicParms,
    TpmuSensitiveComposite, TpmuSymKeyBits,
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};
use zeroize::{Zeroize, Zeroizing};

/// Import a PEM private key.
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

    /// PEM input file (default: stdin)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// PEM output file (default: stdout)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,

    /// new key password (hex)
    #[argh(option, arg_name = "hex")]
    pub password: Option<Password>,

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

impl Task for Import {
    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        let parent = self.parent.into();
        let (parent_handle, name_alg, auth) =
            task_state.resolve_auth(device, parent, TpmCc::Import)?;

        let (mut public, mut sensitive) = self.parse_external_key(name_alg)?;
        let password = self.password.as_deref().unwrap_or_default();
        sensitive.0.auth_value = Tpm2bAuth::try_from(password)?;
        let policy = ObjectPolicy::plain(
            self.policy.iter().map(Ok),
            task_state,
            device,
            public.name_alg,
        )?;
        public.auth_policy = policy.key_digest()?;
        let object_name = tpm_make_name(&public)?;
        let (parent_public, _) = device.read_public(parent_handle).map_err(device_err)?;
        let (duplicate, in_sym_seed) =
            Self::build_import_blob(&parent_public, &sensitive.0, &object_name)?;
        drop(sensitive);
        let public = Tpm2bPublic { inner: public };
        let file = if self.loadable {
            let private = task_state.import_key(
                device,
                parent_handle,
                &public,
                &duplicate,
                &in_sym_seed,
                &auth,
            )?;
            TpmKeyFile::from_parts(TpmKeyType::Loadable, parent, &public, &private, None)?
        } else {
            TpmKeyFile::from_parts(
                TpmKeyType::Importable,
                parent,
                &public,
                &duplicate,
                Some(&in_sym_seed),
            )?
        }
        .with_empty_auth(password.is_empty())
        .with_policy(policy.common)
        .with_auth_policy(policy.paths)
        .with_description(self.description.clone());
        write_key_data(writer, &file, self.output.as_deref())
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
        let plaintext = Zeroizing::new(write_object(sensitive)?);
        let (mut seed, in_sym_seed) = match parent.object_type {
            TpmAlgId::Rsa => TpmRsaExternalKey::try_from(parent)?.to_seed(hash)?,
            TpmAlgId::Ecc => TpmEccExternalKey::try_from(parent)?.to_seed(hash)?,
            _ => return Err(anyhow!("invalid parent key type")),
        };

        let duplicate = OuterWrap { hash, cipher }.protect(&seed, object_name, &plaintext);
        seed.as_mut().zeroize();
        Ok((duplicate?, in_sym_seed))
    }

    /// Parses an external PEM private key and resolves its public-area template.
    ///
    /// When `algorithm` is omitted, the template is an unrestricted `:null`
    /// key of the imported type and size.
    ///
    /// # Errors
    ///
    /// Returns an error if the input is not valid PEM containing a supported
    /// private key, the key cannot be parsed as RSA or ECC, or `algorithm` does
    /// not match the imported key.
    fn parse_external_key(&self, name_alg: TpmAlgId) -> Result<(TpmtPublic, SensitiveArea)> {
        let input = read_key_input(self.input.as_deref())?;
        let blocks = pem::parse_many(&*input).map_err(|_| anyhow!("invalid PEM input"))?;
        drop(input);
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
        let key = PKey::private_key_from_der(&der).context("invalid DER private key")?;
        drop(der);
        let area = |sensitive_type, sensitive| {
            SensitiveArea(Tpm2bSensitive::from(TpmtSensitive {
                sensitive_type,
                sensitive,
                ..Default::default()
            }))
        };
        let ec_ids = [
            Id::EC,
            #[cfg(feature = "openssl")]
            Id::SM2,
        ];
        match key.id() {
            Id::RSA | Id::RSA_PSS => {
                let (key, private) = TpmRsaExternalKey::from_private_key(key.rsa()?.as_ref())?;
                let component = TpmuSensitiveComposite::Rsa(private.as_ref().try_into()?);
                let sensitive = area(TpmAlgId::Rsa, component);
                let template =
                    self.resolve_import_template(ImportKeyShape::Rsa(key.key_bits()), name_alg)?;
                Ok((key.to_public(&template), sensitive))
            }
            id if ec_ids.contains(&id) => {
                let (key, private) = TpmEccExternalKey::from_private_key(key.ec_key()?.as_ref())?;
                let component = TpmuSensitiveComposite::Ecc(private.as_ref().try_into()?);
                let sensitive = area(TpmAlgId::Ecc, component);
                let template = self
                    .resolve_import_template(ImportKeyShape::Ecc(key.curve().into()), name_alg)?;
                Ok((key.to_public(&template), sensitive))
            }
            _ => bail!("expected an RSA or EC private key"),
        }
    }

    fn resolve_import_template(
        &self,
        shape: ImportKeyShape,
        name_alg: TpmAlgId,
    ) -> Result<TpmPublicTemplate> {
        let template = if let Some(template) = &self.algorithm {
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
                .with_name_alg(name_alg.try_into()?)
                .with_object_attributes(TpmaObject::SIGN_ENCRYPT | TpmaObject::DECRYPT)
        };
        let attributes = parse_import_attributes(
            self.password.is_some(),
            !self.policy.is_empty(),
            self.lock,
            &template,
        );
        let symmetric = if template.is_storage_parent() {
            default_symmetric()
        } else {
            TpmtSymDefObject::default()
        };
        Ok(template
            .with_object_attributes(attributes)
            .with_symmetric(symmetric))
    }
}
