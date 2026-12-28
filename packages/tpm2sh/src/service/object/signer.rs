// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    Object, ObjectStore, Service,
    child::{Material, SIGNING_HASH},
    ticket_digest,
};
use crate::{command::sign::Scheme, service::Profile};
use openssl::{
    bn::BigNumRef,
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    md::Md,
    memcmp,
    pkey::{Id, PKey, Public},
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    rsa::Padding,
    sign::RsaPssSaltlen,
};
use std::rc::Rc;
use tpm2_crypto::{TpmHash, TpmRsaExternalKey, tpm_make_name};
use tpm2_protocol::{
    data::{
        Tpm2bDigest, Tpm2bName, Tpm2bPublic, TpmAlgId, TpmEccCurve, TpmRc, TpmRcBase, TpmRcIndex,
        TpmRh, TpmSt, TpmVerifiedHeader, TpmaObject, TpmsSignatureEcc, TpmtPublic, TpmtSigScheme,
        TpmtSignature, TpmtTkVerified, TpmuAsymScheme, TpmuPublicId, TpmuPublicParms,
        TpmuSignature, TpmuTkVerifiedMeta,
    },
    frame::{
        TpmLoadExternalCommand, TpmLoadExternalResponse, TpmReadPublicResponse, TpmSignCommand,
        TpmSignResponse, TpmVerifySignatureCommand, TpmVerifySignatureResponse,
    },
};
use zeroize::Zeroizing;

pub(super) fn encode_ecdsa(sig: &EcdsaSig, hash: TpmHash) -> Result<TpmuSignature, TpmRc> {
    let component = |n: &BigNumRef| {
        n.to_vec_padded(32)
            .map_err(|_| Service::FAILURE)?
            .as_slice()
            .try_into()
            .map_err(|_| Service::FAILURE)
    };
    Ok(TpmuSignature::Ecdsa(TpmsSignatureEcc {
        hash: hash.into(),
        signature_r: component(sig.r())?,
        signature_s: component(sig.s())?,
    }))
}

pub(super) struct Signer {
    pub(super) public: TpmReadPublicResponse,
    key: PKey<Public>,
    scheme: Option<Scheme>,
}

impl Signer {
    const SCHEME: TpmRc = Service::indexed(TpmRcBase::Scheme, TpmRcIndex::Parameter(2));
    const SIGNATURE: TpmRc = Service::indexed(TpmRcBase::Signature, TpmRcIndex::Parameter(2));

    pub(super) fn new(public: TpmtPublic) -> Result<Self, TpmRc> {
        Service::hash(public.name_alg, 2)?;
        if public.object_attributes != TpmaObject::SIGN_ENCRYPT || !public.auth_policy.is_empty() {
            return Err(Object::PUBLIC);
        }
        let (key, algorithm, details) = match (&public.parameters, &public.unique) {
            (TpmuPublicParms::Ecc(params), TpmuPublicId::Ecc(point)) => {
                if params.symmetric.algorithm != TpmAlgId::Null
                    || params.kdf.scheme != TpmAlgId::Null
                {
                    return Err(Object::PUBLIC);
                }
                if params.curve_id != TpmEccCurve::NistP256 {
                    return Err(Service::indexed(TpmRcBase::Curve, TpmRcIndex::Parameter(2)));
                }
                if !matches!(params.scheme.scheme, TpmAlgId::Null | TpmAlgId::Ecdsa) {
                    return Err(Self::SCHEME);
                }
                let key =
                    PKey::from_ec_key(Object::p256_key(point)?).map_err(|_| Service::FAILURE)?;
                (key, params.scheme.scheme, params.scheme.details)
            }
            (TpmuPublicParms::Rsa(params), TpmuPublicId::Rsa(_)) => {
                if params.symmetric.algorithm != TpmAlgId::Null
                    || params.key_bits.value() != 2048
                    || !matches!(params.exponent.value(), 0 | 65537)
                {
                    return Err(Object::PUBLIC);
                }
                if !matches!(
                    params.scheme.scheme,
                    TpmAlgId::Null | TpmAlgId::Rsassa | TpmAlgId::Rsapss
                ) {
                    return Err(Self::SCHEME);
                }
                let rsa = TpmRsaExternalKey::try_from(&public).map_err(|_| Object::PUBLIC)?;
                let key = PKey::try_from(&rsa).map_err(|_| Object::PUBLIC)?;
                (key, params.scheme.scheme, params.scheme.details)
            }
            _ => return Err(Object::PUBLIC),
        };
        let scheme = match (algorithm, details) {
            (TpmAlgId::Null, TpmuAsymScheme::Null) => None,
            (_, TpmuAsymScheme::Hash(hash)) => Some(
                Scheme::new(algorithm, Service::hash(hash.hash_alg, 2)?)
                    .map_err(|_| Self::SCHEME)?,
            ),
            _ => return Err(Self::SCHEME),
        };
        let name = tpm_make_name(&public).map_err(|_| Service::FAILURE)?;
        Ok(Self {
            public: TpmReadPublicResponse {
                handles: [],
                out_public: Tpm2bPublic { inner: public },
                name,
                qualified_name: name,
            },
            key,
            scheme,
        })
    }

    fn verify(&self, request: &TpmVerifySignatureCommand, profile: &Profile) -> Result<(), TpmRc> {
        let signature = &request.signature;
        let hash_id = match (self.key.id(), &signature.signature) {
            (Id::EC, TpmuSignature::Ecdsa(sig)) => {
                if sig.signature_r.len() > 32 || sig.signature_s.len() > 32 {
                    return Err(Self::SIGNATURE);
                }
                sig.hash
            }
            (Id::RSA, TpmuSignature::Rsassa(sig) | TpmuSignature::Rsapss(sig)) => sig.hash,
            _ => return Err(Self::SCHEME),
        };
        let hash = profile.hash(hash_id, 2)?;
        let scheme = Scheme::new(signature.sig_alg, hash).map_err(|_| Self::SCHEME)?;
        if self.scheme.is_some_and(|fixed| fixed != scheme) {
            return Err(Self::SCHEME);
        }
        if request.digest.len() != hash.size() {
            return Err(Service::SIZE);
        }
        let bytes = scheme.signature(signature).map_err(|_| Self::SIGNATURE)?;
        let md = Md::from_nid(MessageDigest::from(hash).type_()).ok_or(Service::FAILURE)?;
        let mut ctx = PkeyCtx::new(&self.key).map_err(|_| Service::FAILURE)?;
        ctx.verify_init().map_err(|_| Service::FAILURE)?;
        ctx.set_signature_md(md).map_err(|_| Service::FAILURE)?;
        if matches!(scheme, Scheme::Rsapss(_)) {
            ctx.set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| Service::FAILURE)?;
            ctx.set_rsa_mgf1_md(md).map_err(|_| Service::FAILURE)?;
            ctx.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|_| Service::FAILURE)?;
        }
        if !ctx
            .verify(&request.digest, &bytes)
            .map_err(|_| Self::SIGNATURE)?
        {
            return Err(Self::SIGNATURE);
        }
        Ok(())
    }
}

impl ObjectStore {
    pub(in crate::service) fn sign(
        &self,
        request: &TpmSignCommand,
    ) -> Result<TpmSignResponse, TpmRc> {
        let key_error = Service::indexed(TpmRcBase::Key, TpmRcIndex::Handle(1));
        let Object::Child(child) = self.get(request.handles[0])? else {
            return Err(key_error);
        };
        let Material::Signing(key) = &child.material else {
            return Err(key_error);
        };
        let scheme = Scheme::Ecdsa(SIGNING_HASH);
        if request.in_scheme != TpmtSigScheme::default() && request.in_scheme != scheme.into() {
            return Err(Service::indexed(
                TpmRcBase::Scheme,
                TpmRcIndex::Parameter(2),
            ));
        }
        let ticket = &request.validation;
        if ticket.tag != TpmSt::HashCheck
            || ticket.hierarchy != TpmRh::Null
            || !ticket.digest.is_empty()
        {
            return Err(Service::indexed(
                TpmRcBase::Ticket,
                TpmRcIndex::Parameter(3),
            ));
        }
        if request.digest.len() != SIGNING_HASH.size() {
            return Err(Service::SIZE);
        }
        let ec = key.ec_key().map_err(|_| Service::FAILURE)?;
        let sig = EcdsaSig::sign(&request.digest, &ec).map_err(|_| Service::FAILURE)?;
        Ok(TpmSignResponse {
            handles: [],
            signature: TpmtSignature {
                sig_alg: scheme.algorithm(),
                signature: encode_ecdsa(&sig, SIGNING_HASH)?,
            },
        })
    }

    pub(in crate::service) fn load_external(
        &mut self,
        mut request: TpmLoadExternalCommand,
    ) -> Result<TpmLoadExternalResponse, TpmRc> {
        if request.in_private.take().is_some() {
            return Err(Service::VALUE);
        }
        if request.hierarchy != TpmRh::Owner {
            return Err(Service::indexed(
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
                .map_err(|_| Service::FAILURE)?,
            hmac: ticket_digest(proof, metadata.tag(), digest, name)?,
        })
    }

    pub(in crate::service) fn verify_signature(
        &mut self,
        request: &TpmVerifySignatureCommand,
        profile: &Profile,
    ) -> Result<TpmVerifySignatureResponse, TpmRc> {
        let Object::Signer(signer) = self.get(request.handles[0])? else {
            return Err(Service::indexed(
                TpmRcBase::Attributes,
                TpmRcIndex::Handle(1),
            ));
        };
        signer.verify(request, profile)?;
        let name = signer.public.name;
        if self.verification_proof.is_none() {
            let mut proof = Zeroizing::new([0; Service::DIGEST_SIZE]);
            rand_bytes(proof.as_mut()).map_err(|_| Service::FAILURE)?;
            self.verification_proof = Some(proof);
            self.dirty = true;
        }
        Ok(TpmVerifySignatureResponse {
            handles: [],
            validation: self.verified_ticket(&request.digest, &name)?,
        })
    }

    const TICKET: TpmRc = Service::indexed(TpmRcBase::Ticket, TpmRcIndex::Parameter(4));

    pub(in crate::service) fn check_ticket(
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
