// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use crate::{
    cli::Task,
    command::common::{
        Password, build_policy_command_list, default_symmetric, parse_import_attributes,
    },
    command::policy::PlainPolicy,
    command::wrap::OuterWrap,
    error::device_err,
    io::{read_key_input, write_key_data, write_object},
    task::TaskContext,
};
use anyhow::{Context, Result, anyhow, bail};
use argh::FromArgs;
use openssl::{
    pkey::{Id, PKey},
    symm::Cipher,
};
use std::{path::PathBuf, str::FromStr};
use tpm2_crypto::{
    TpmEccExternalKey, TpmExternalKey, TpmHash, TpmPublicTemplate, TpmRsaExternalKey, tpm_make_name,
};
use tpm2_protocol::data::{
    Tpm2bAuth, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bName, Tpm2bPrivate, Tpm2bPublic,
    Tpm2bSensitive, TpmAlgId, TpmCc, TpmEccCurve, TpmtPublic, TpmtSensitive, TpmtSymDefObject,
    TpmuPublicParms, TpmuSensitiveComposite, TpmuSymKeyBits,
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyType};
use zeroize::Zeroizing;

/// Convert a PEM private key to a TPMKey file.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "import", help_triggers("-h", "--help", "help"))]
pub struct Import {
    /// parent handle (eight hexadecimal digits)
    #[argh(positional)]
    parent: crate::handle::ObjectHandle,

    /// object algorithm, e.g., rsa-2048:sha256:rsassa
    #[argh(positional)]
    pub algorithm: Option<TpmPublicTemplate>,

    /// create a loadable key instead of an importable key
    #[argh(switch)]
    pub loadable: bool,

    /// description to store in the TPMKey file
    #[argh(option)]
    pub description: Option<String>,

    /// PEM input file (default: standard input)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// PEM output file (default: standard output)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,

    /// authorization value for the new object in hexadecimal
    #[argh(option)]
    pub password: Option<Password>,

    /// policy expression (repeat to combine with and)
    #[argh(option)]
    policy: Vec<PlainPolicy>,

    /// enable dictionary attack protection
    #[argh(switch)]
    pub lock: bool,
}

enum ImportKeyShape {
    Rsa(tpm2_protocol::basic::TpmUint16),
    Ecc(tpm2_crypto::TpmEllipticCurve),
}

impl Task for Import {
    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        let (parent_handle, name_alg, auth) =
            task_state.resolve_auth(device, self.parent.into(), TpmCc::Import)?;

        let user_auth = Tpm2bAuth::try_from(self.password.as_deref().unwrap_or_default())?;
        let (mut public, sensitive) = self.parse_external_key(name_alg)?;
        let (auth_policy, commands) =
            build_policy_command_list(&self.policy, task_state, device, public.name_alg)?;
        public.auth_policy = auth_policy;
        let object_name = tpm_make_name(&public)?;
        let sensitive = Tpm2bSensitive::from(TpmtSensitive {
            sensitive_type: public.object_type,
            auth_value: user_auth,
            seed_value: Tpm2bDigest::default(),
            sensitive,
        });
        let (parent_public, _) = device.read_public(parent_handle).map_err(device_err)?;
        let (duplicate, in_sym_seed) =
            Self::build_import_blob(&parent_public, &sensitive, &object_name)?;
        let public = Tpm2bPublic { inner: public };
        let (policy, paths) = task_state.save_key_policy(device, commands)?;
        let file = if self.loadable {
            let private = task_state.import_key(
                device,
                parent_handle,
                &public,
                &duplicate,
                &in_sym_seed,
                &auth,
            )?;
            TpmKeyFile::from_parts(TpmKeyType::Loadable, parent_handle, &public, &private, None)?
        } else {
            TpmKeyFile::from_parts(
                TpmKeyType::Importable,
                parent_handle,
                &public,
                &duplicate,
                Some(&in_sym_seed),
            )?
        }
        .with_empty_auth(user_auth.is_empty())
        .with_policy(policy)
        .with_auth_policy(paths)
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
        let (seed, in_sym_seed) = match parent.object_type {
            TpmAlgId::Rsa => TpmRsaExternalKey::try_from(parent)?.to_seed(hash)?,
            TpmAlgId::Ecc => TpmEccExternalKey::try_from(parent)?.to_seed(hash)?,
            _ => return Err(anyhow!("invalid parent key type")),
        };

        let plaintext = Zeroizing::new(write_object(sensitive)?);
        let duplicate = OuterWrap { hash, cipher }.protect(&seed, object_name, &plaintext)?;
        Ok((duplicate, in_sym_seed))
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
    fn parse_external_key(
        &self,
        name_alg: TpmAlgId,
    ) -> Result<(TpmtPublic, TpmuSensitiveComposite)> {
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
        match key.id() {
            Id::RSA | Id::RSA_PSS => {
                let (key, private) = TpmRsaExternalKey::from_private_key(key.rsa()?.as_ref())?;
                let template =
                    self.resolve_import_template(&ImportKeyShape::Rsa(key.key_bits()), name_alg)?;
                Ok((
                    key.to_public(&template),
                    TpmuSensitiveComposite::Rsa(private),
                ))
            }
            Id::EC | Id::SM2 => {
                let (key, private) = TpmEccExternalKey::from_private_key(key.ec_key()?.as_ref())?;
                let template =
                    self.resolve_import_template(&ImportKeyShape::Ecc(key.curve()), name_alg)?;
                Ok((
                    key.to_public(&template),
                    TpmuSensitiveComposite::Ecc(private),
                ))
            }
            _ => bail!("expected an RSA or EC private key"),
        }
    }

    fn resolve_import_template(
        &self,
        shape: &ImportKeyShape,
        name_alg: TpmAlgId,
    ) -> Result<TpmPublicTemplate> {
        let template = match &self.algorithm {
            Some(template) => Self::validate_import_template(shape, template)?,
            None => Self::default_unrestricted_template(shape, name_alg)?,
        };
        let attributes = parse_import_attributes(
            self.password.is_some(),
            !self.policy.is_empty(),
            self.lock,
            &template,
        )?;
        let symmetric = if template.is_storage_parent() {
            default_symmetric()
        } else {
            TpmtSymDefObject::default()
        };
        Ok(template
            .with_object_attributes(attributes)
            .with_symmetric(symmetric))
    }

    fn validate_import_template(
        shape: &ImportKeyShape,
        template: &TpmPublicTemplate,
    ) -> Result<TpmPublicTemplate> {
        match shape {
            ImportKeyShape::Rsa(key_bits) => {
                let TpmuPublicParms::Rsa(parms) = template.public_parms() else {
                    return Err(anyhow!("algorithm type does not match imported key"));
                };
                if parms.key_bits != *key_bits {
                    return Err(anyhow!("algorithm size does not match imported key"));
                }
            }
            ImportKeyShape::Ecc(curve) => {
                let TpmuPublicParms::Ecc(parms) = template.public_parms() else {
                    return Err(anyhow!("algorithm type does not match imported key"));
                };
                if parms.curve_id != TpmEccCurve::from(*curve) {
                    return Err(anyhow!("algorithm curve does not match imported key"));
                }
            }
        }
        Ok(template.clone())
    }

    fn default_unrestricted_template(
        shape: &ImportKeyShape,
        name_alg: TpmAlgId,
    ) -> Result<TpmPublicTemplate> {
        let hash = TpmHash::try_from(name_alg)?;
        let s = match shape {
            ImportKeyShape::Rsa(key_bits) => format!("rsa-{key_bits}:{hash}:null"),
            ImportKeyShape::Ecc(curve) => format!("ecc-{curve}:{hash}:null"),
        };
        TpmPublicTemplate::from_str(&s).map_err(Into::into)
    }
}
