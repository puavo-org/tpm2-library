// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, Object, ObjectStore, ticket_digest};
use openssl::{bn::BigNum, ec::EcKey, ecdsa::EcdsaSig, memcmp, pkey::Public, rand::rand_bytes};
use std::rc::Rc;
use tpm2_crypto::tpm_make_name;
use tpm2_protocol::{
    data::{
        Tpm2bDigest, Tpm2bName, Tpm2bPublic, TpmAlgId, TpmEccCurve, TpmRc, TpmRcBase, TpmRcIndex,
        TpmRh, TpmVerifiedHeader, TpmaObject, TpmtPublic, TpmtTkVerified, TpmuAsymScheme,
        TpmuPublicId, TpmuPublicParms, TpmuSignature, TpmuTkVerifiedMeta,
    },
    frame::{
        TpmLoadExternalCommand, TpmLoadExternalResponse, TpmReadPublicResponse,
        TpmVerifySignatureCommand, TpmVerifySignatureResponse,
    },
};
use zeroize::Zeroizing;

pub(super) struct Signer {
    pub(super) public: TpmReadPublicResponse,
    key: EcKey<Public>,
    scheme_hash: Option<TpmAlgId>,
}

impl Signer {
    const SCHEME: TpmRc = Emulator::indexed(TpmRcBase::Scheme, TpmRcIndex::Parameter(2));
    const SIGNATURE: TpmRc = Emulator::indexed(TpmRcBase::Signature, TpmRcIndex::Parameter(2));

    pub(super) fn new(public: TpmtPublic) -> Result<Self, TpmRc> {
        let (TpmuPublicParms::Ecc(params), TpmuPublicId::Ecc(point)) =
            (&public.parameters, &public.unique)
        else {
            return Err(Object::PUBLIC);
        };
        Emulator::hash(public.name_alg, 2)?;
        if public.object_attributes != TpmaObject::SIGN_ENCRYPT
            || !public.auth_policy.is_empty()
            || params.symmetric.algorithm != TpmAlgId::Null
            || params.kdf.scheme != TpmAlgId::Null
        {
            return Err(Object::PUBLIC);
        }
        if params.curve_id != TpmEccCurve::NistP256 {
            return Err(Emulator::indexed(
                TpmRcBase::Curve,
                TpmRcIndex::Parameter(2),
            ));
        }
        let scheme_hash = match (params.scheme.scheme, params.scheme.details) {
            (TpmAlgId::Null, TpmuAsymScheme::Null) => None,
            (TpmAlgId::Ecdsa, TpmuAsymScheme::Hash(scheme)) => {
                Emulator::hash(scheme.hash_alg, 2)?;
                Some(scheme.hash_alg)
            }
            _ => return Err(Self::SCHEME),
        };
        let key = Object::p256_key(point)?;
        let name = tpm_make_name(&public).map_err(|_| Emulator::FAILURE)?;
        Ok(Self {
            public: TpmReadPublicResponse {
                handles: [],
                out_public: Tpm2bPublic { inner: public },
                name,
                qualified_name: name,
            },
            key,
            scheme_hash,
        })
    }

    fn verify(&self, request: &TpmVerifySignatureCommand) -> Result<(), TpmRc> {
        let TpmuSignature::Ecdsa(sig) = &request.signature.signature else {
            return Err(Self::SCHEME);
        };
        if self.scheme_hash.is_some_and(|hash| hash != sig.hash) {
            return Err(Self::SCHEME);
        }
        if request.digest.len() != Emulator::hash(sig.hash, 2)?.size() {
            return Err(Emulator::SIZE);
        }
        let scalar = |bytes: &[u8]| {
            if !(1..=32).contains(&bytes.len()) {
                return Err(Self::SIGNATURE);
            }
            BigNum::from_slice(bytes).map_err(|_| Emulator::FAILURE)
        };
        let signature =
            EcdsaSig::from_private_components(scalar(&sig.signature_r)?, scalar(&sig.signature_s)?)
                .map_err(|_| Emulator::FAILURE)?;
        if !signature
            .verify(&request.digest, &self.key)
            .map_err(|_| Emulator::FAILURE)?
        {
            return Err(Self::SIGNATURE);
        }
        Ok(())
    }
}

impl ObjectStore {
    pub(in crate::emulator) fn load_external(
        &mut self,
        request: TpmLoadExternalCommand,
    ) -> Result<TpmLoadExternalResponse, TpmRc> {
        if request.in_private.is_some() {
            return Err(Emulator::VALUE);
        }
        if request.hierarchy != TpmRh::Owner {
            return Err(Emulator::indexed(
                TpmRcBase::Hierarchy,
                TpmRcIndex::Parameter(3),
            ));
        }
        let handle = self.vacant_handle()?;
        let signer = Signer::new(request.in_public.inner)?;
        let name = signer.public.name;
        self.transient
            .insert(handle, Object::Signer(Rc::new(signer)));
        Ok(TpmLoadExternalResponse {
            handles: [handle.into()],
            name,
        })
    }

    fn verified_ticket(
        &self,
        digest: &Tpm2bDigest,
        name: &Tpm2bName,
    ) -> Result<TpmtTkVerified, TpmRc> {
        let proof = self.verification_proof.as_ref().ok_or(Self::TICKET)?;
        let metadata = TpmuTkVerifiedMeta::Verified;
        Ok(TpmtTkVerified {
            header: TpmVerifiedHeader::new(TpmRh::Owner.value().into(), metadata)
                .map_err(|_| Emulator::FAILURE)?,
            hmac: ticket_digest(proof, metadata.tag(), digest, name)?,
        })
    }

    pub(in crate::emulator) fn verify_signature(
        &mut self,
        request: &TpmVerifySignatureCommand,
    ) -> Result<TpmVerifySignatureResponse, TpmRc> {
        let Object::Signer(signer) = self.get(request.handles[0])? else {
            return Err(Emulator::indexed(
                TpmRcBase::Attributes,
                TpmRcIndex::Handle(1),
            ));
        };
        signer.verify(request)?;
        let name = signer.public.name;
        if self.verification_proof.is_none() {
            let mut proof = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
            rand_bytes(proof.as_mut()).map_err(|_| Emulator::FAILURE)?;
            self.verification_proof = Some(proof);
            self.dirty = true;
        }
        Ok(TpmVerifySignatureResponse {
            handles: [],
            validation: self.verified_ticket(&request.digest, &name)?,
        })
    }

    const TICKET: TpmRc = Emulator::indexed(TpmRcBase::Ticket, TpmRcIndex::Parameter(4));

    pub(in crate::emulator) fn check_ticket(
        &self,
        ticket: &TpmtTkVerified,
        digest: &Tpm2bDigest,
        name: &Tpm2bName,
    ) -> Result<(), TpmRc> {
        let expected = self.verified_ticket(digest, name)?;
        if ticket.header != expected.header
            || ticket.hmac.len() != expected.hmac.len()
            || !memcmp::eq(&ticket.hmac, &expected.hmac)
        {
            return Err(Self::TICKET);
        }
        Ok(())
    }
}
