// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, ObjectStore, PcrBank, child::Material};
use crate::command::Scheme;
use openssl::{
    ecdsa::EcdsaSig,
    pkey::{PKey, Private},
    rsa::Padding,
    sign::{RsaPssSaltlen, Signer},
};
use std::time::Instant;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    constant::MAX_RSA_KEY_BYTES,
    data::{
        Tpm2bAttest, TpmRc, TpmRcBase, TpmRcIndex, TpmRh, TpmSt, TpmsAttest, TpmsClockInfo,
        TpmsQuoteInfo, TpmsSignatureEcc, TpmsSignatureRsa, TpmtSigScheme, TpmtSignature,
        TpmuAttest, TpmuSignature,
    },
    frame::{TpmQuoteCommand, TpmQuoteResponse},
};

pub(super) struct Clock {
    started: Instant,
    pub(super) offset: u64,
    pub(super) reset_count: u32,
    pub(super) restart_count: u32,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            offset: 0,
            reset_count: 0,
            restart_count: 0,
        }
    }
}

impl Clock {
    pub(super) fn millis(&self) -> Result<u64, TpmRc> {
        let elapsed =
            u64::try_from(self.started.elapsed().as_millis()).map_err(|_| Emulator::FAILURE)?;
        self.offset.checked_add(elapsed).ok_or(Emulator::FAILURE)
    }
}

impl ObjectStore {
    pub(in crate::emulator) fn quote(
        &mut self,
        request: &TpmQuoteCommand,
        pcrs: &PcrBank,
        firmware: [u32; 2],
    ) -> Result<TpmQuoteResponse, TpmRc> {
        let child = self.child(request.handles[0])?;
        let Material::Attestation { key, scheme } = &child.material else {
            return Err(Emulator::indexed(TpmRcBase::Type, TpmRcIndex::Handle(1)));
        };
        if request.in_scheme != TpmtSigScheme::default() && request.in_scheme != (*scheme).into() {
            return Err(Emulator::indexed(
                TpmRcBase::Scheme,
                TpmRcIndex::Parameter(2),
            ));
        }
        let pcr_digest = pcrs.digest(&request.pcr_select, 3, scheme.hash())?;
        let qualified_signer = child.public.qualified_name;
        let mut version = (u64::from(firmware[0]) << 32) | u64::from(firmware[1]);
        let mut resets = self.clock.reset_count;
        let mut restarts = self.clock.restart_count;
        if !matches!(child.parent.hierarchy, TpmRh::Endorsement | TpmRh::Platform) {
            let parent = self.primaries.get(&child.parent).ok_or(Emulator::FAILURE)?;
            let mut mask = [[0; 4]; 4];
            TpmHash::Sha256
                .kdfa_into(
                    parent.proof.as_ref(),
                    b"OBFUSCATE",
                    &qualified_signer,
                    &[],
                    128,
                    mask.as_flattened_mut(),
                )
                .map_err(|_| Emulator::FAILURE)?;
            let [high, low, reset, restart] = mask.map(u32::from_be_bytes);
            version = version.wrapping_add((u64::from(high) << 32) | u64::from(low));
            resets = resets.wrapping_add(reset);
            restarts = restarts.wrapping_add(restart);
        }
        let inner = TpmsAttest {
            attest_type: TpmSt::AttestQuote,
            qualified_signer,
            extra_data: request.qualifying_data,
            clock_info: TpmsClockInfo {
                clock: self.clock.millis()?.into(),
                reset_count: resets.into(),
                restart_count: restarts.into(),
                safe: true.into(),
            },
            firmware_version: version.into(),
            attested: TpmuAttest::Quote(TpmsQuoteInfo {
                pcr_select: request.pcr_select,
                pcr_digest,
            }),
        };
        let signature = Self::sign_quote(key, *scheme, &inner)?;
        self.dirty = true;
        Ok(TpmQuoteResponse {
            handles: [],
            quoted: Tpm2bAttest { inner },
            signature,
        })
    }

    fn sign_quote(
        key: &PKey<Private>,
        scheme: Scheme,
        attest: &TpmsAttest,
    ) -> Result<TpmtSignature, TpmRc> {
        let mut bytes = [0; TpmsAttest::SIZE];
        let mut message = TpmWriter::new(&mut bytes);
        attest
            .marshal(&mut message)
            .map_err(|_| Emulator::FAILURE)?;
        let md = scheme.hash().into();
        let mut signer = Signer::new(md, key).map_err(|_| Emulator::FAILURE)?;
        if matches!(scheme, Scheme::Rsapss(_)) {
            signer
                .set_rsa_padding(Padding::PKCS1_PSS)
                .and_then(|()| signer.set_rsa_mgf1_md(md))
                .and_then(|()| signer.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH))
                .map_err(|_| Emulator::FAILURE)?;
        }
        let mut signature = [0; MAX_RSA_KEY_BYTES];
        let len = signer
            .sign_oneshot(&mut signature, message.as_bytes())
            .map_err(|_| Emulator::FAILURE)?;
        let bytes = &signature[..len];
        let hash = scheme.hash().into();
        let signature = match scheme {
            Scheme::Ecdsa(_) => {
                let sig = EcdsaSig::from_der(bytes).map_err(|_| Emulator::FAILURE)?;
                let component = |n: &openssl::bn::BigNumRef| {
                    n.to_vec_padded(32)
                        .map_err(|_| Emulator::FAILURE)?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Emulator::FAILURE)
                };
                TpmuSignature::Ecdsa(TpmsSignatureEcc {
                    hash,
                    signature_r: component(sig.r())?,
                    signature_s: component(sig.s())?,
                })
            }
            Scheme::Rsassa(_) | Scheme::Rsapss(_) => {
                let sig = TpmsSignatureRsa {
                    hash,
                    sig: bytes.try_into().map_err(|_| Emulator::FAILURE)?,
                };
                if matches!(scheme, Scheme::Rsapss(_)) {
                    TpmuSignature::Rsapss(sig)
                } else {
                    TpmuSignature::Rsassa(sig)
                }
            }
        };
        Ok(TpmtSignature {
            sig_alg: scheme.algorithm(),
            signature,
        })
    }
}
