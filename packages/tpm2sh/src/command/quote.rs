// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    cli::Task,
    command::{credential::AttestationKey, sign::Scheme},
    handle::ObjectHandle,
    io::{write_binary, write_object},
    pcr::{PcrSelection, PcrValues},
    task::TaskContext,
};
use anyhow::{Result, bail, ensure};
use argh::FromArgs;
use openssl::{
    rsa::Padding,
    sign::{RsaPssSaltlen, Verifier},
};
use std::{io::Write, path::PathBuf, str::FromStr};
use tpm2_protocol::{
    TpmSized, TpmUnmarshal,
    basic::Tpm2b,
    data::{Tpm2bData, TpmCc, TpmsAttest, TpmtSigScheme, TpmtSignature, TpmuAttest},
    frame::{TpmQuoteCommand, TpmQuoteResponse},
};

#[derive(Debug)]
pub(super) struct Nonce(Tpm2bData);

impl FromStr for Nonce {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        ensure!(
            (32..=128).contains(&value.len()),
            "expected a 16 to 64 byte hexadecimal nonce"
        );
        let mut bytes = [0; 64];
        let nonce = &mut bytes[..value.len() / 2];
        hex::decode_to_slice(value, nonce)?;
        Ok(Self(Tpm2bData::try_from(&*nonce)?))
    }
}

impl AttestationKey {
    /// The size limit of a quote file.
    pub(super) const QUOTE_LIMIT: usize = TpmQuoteResponse::SIZE;

    /// Verifies a quote file: the TPM2B_ATTEST and TPMT_SIGNATURE response
    /// parameters of TPM2_Quote.
    pub(super) fn verify_quote(
        &self,
        quote: &[u8],
        nonce: &Nonce,
        baseline: &PcrValues,
    ) -> Result<()> {
        let (message, rest) = Tpm2b::<{ TpmsAttest::SIZE }>::cast_prefix(quote)?;
        let message = message.data();
        let (signature, rest) = TpmtSignature::unmarshal(rest)?;
        ensure!(rest.is_empty(), "trailing quote data");
        let bytes = self.scheme.signature(&signature)?;
        let md = self.scheme.hash().into();
        let mut verifier = Verifier::new(md, &self.key)?;
        if matches!(self.scheme, Scheme::Rsapss(_)) {
            verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
            verifier.set_rsa_mgf1_md(md)?;
            verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
        }
        ensure!(
            verifier.verify_oneshot(&bytes, message)?,
            "invalid quote signature"
        );
        let (attest, rest) = TpmsAttest::unmarshal(message)?;
        ensure!(rest.is_empty(), "trailing attestation data");
        let TpmuAttest::Quote(quote) = attest.attested else {
            bail!("expected a TPM quote");
        };
        ensure!(attest.extra_data == nonce.0, "quote nonce mismatch");
        ensure!(
            quote.pcr_digest == baseline.digest(self.scheme.hash(), &quote.pcr_select)?,
            "quote PCR digest mismatch"
        );
        Ok(())
    }
}

/// Quote selected PCRs.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "quote",
    usage = "[options] --nonce <hex> --pcrs <selection> <attestation-key>",
    help_triggers("-h", "--help", "help")
)]
pub struct Quote {
    /// attestation key handle
    #[argh(positional, arg_name = "attestation-key")]
    attestation_key: ObjectHandle,
    /// verifier nonce (16 to 64 bytes)
    #[argh(option, arg_name = "hex")]
    nonce: Nonce,
    /// PCR selection, e.g. sha256:0,2,7
    #[argh(option, arg_name = "selection")]
    pcrs: PcrSelection,
    /// save the quoted PCR values
    #[argh(option, arg_name = "file")]
    pcr_values: Option<PathBuf>,
    /// quote file (default: redirected stdout)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

impl Task for Quote {
    fn requires_redirected_stdout(&self) -> bool {
        self.output.is_none()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.pcr_values.is_none() || self.pcr_values != self.output,
            "quote output files must be distinct"
        );
        Ok(())
    }

    fn run(&self, context: &mut TaskContext, writer: &mut dyn Write, _: bool) -> Result<()> {
        let (device, state) = context.parts()?;
        let (ak, key, auth) = state.resolve_auth_with(
            device,
            self.attestation_key.into(),
            TpmCc::Quote,
            |public| AttestationKey::try_from(public),
        )?;
        let command = TpmQuoteCommand {
            handles: [ak],
            qualifying_data: self.nonce.0,
            in_scheme: TpmtSigScheme::default(),
            pcr_select: self.pcrs.0.clone(),
        };
        let response = state
            .execute(device, &command, Some(&auth))?
            .unmarshal::<TpmQuoteResponse>()?;
        let quote = write_object(&response)?;
        let values = self.pcrs.values(device)?;
        key.verify_quote(quote.as_slice(), &self.nonce, &values)?;
        if let Some(path) = &self.pcr_values {
            write_binary(writer, Some(path), &values.encode()?)?;
        }
        write_binary(writer, self.output.as_deref(), quote.as_slice())
    }
}
