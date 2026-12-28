// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    KeyKind, Object, ObjectStore, Pcrs, Primary, PrimaryId, PrimaryRole, Service,
    wrapping::WrappingKey,
};
use crate::{
    command::{AttestationKey, Scheme},
    io::write_object,
    service::session::AuthValue,
};
use openssl::{
    pkey::{PKey, Private},
    rand::rand_bytes,
};
use tpm2_crypto::{TpmHash, tpm_make_name};
use tpm2_protocol::{
    TpmMarshal, TpmUnmarshal, TpmWriter,
    data::{
        Tpm2bAuth, Tpm2bCreationData, Tpm2bDigest, Tpm2bPublic, Tpm2bSensitive, Tpm2bSensitiveData,
        TpmAlgId, TpmEccCurve, TpmRc, TpmRcBase, TpmRcIndex, TpmRh, TpmaLocality, TpmaObject,
        TpmsCreationData, TpmsEccParms, TpmsSchemeHash, TpmsSensitiveCreate, TpmtEccScheme,
        TpmtPublic, TpmtSensitive, TpmuAsymScheme, TpmuPublicId, TpmuPublicParms,
        TpmuSensitiveComposite,
    },
    frame::{TpmCreateCommand, TpmCreateResponse, TpmReadPublicResponse, TpmUnsealResponse},
};
use tpm2_service::TpmLocality;
use zeroize::{Zeroize, Zeroizing};

pub(super) struct Child {
    pub(super) parent: PrimaryId,
    pub(super) public: TpmReadPublicResponse,
    pub(super) private: Zeroizing<Box<[u8]>>,
    pub(super) auth: AuthValue,
    pub(super) material: Material,
}

pub(super) enum Material {
    Sealed(Zeroizing<Vec<u8>>),
    Attestation { key: PKey<Private>, scheme: Scheme },
    Signing(PKey<Private>),
}

pub(super) const SIGNING_HASH: TpmHash = TpmHash::Sha256;

#[derive(Clone, Copy)]
enum Template {
    Sealed(TpmHash),
    Asymmetric(KeyKind, KeyUsage),
}

#[derive(Clone, Copy)]
enum KeyUsage {
    Attestation(Scheme),
    Signing,
}

impl Template {
    fn validate(public: &TpmtPublic, parent: PrimaryId) -> Result<Self, TpmRc> {
        if public.object_type == TpmAlgId::Ecc
            && !public.object_attributes.contains(TpmaObject::RESTRICTED)
        {
            return Self::validate_signing(public, parent);
        }
        if public.object_type != TpmAlgId::KeyedHash {
            let scheme = AttestationKey::validate_template(public).map_err(|_| Object::PUBLIC)?;
            let kind = match &public.parameters {
                TpmuPublicParms::Ecc(ecc) if ecc.curve_id == TpmEccCurve::NistP256 => {
                    KeyKind::EccP256
                }
                TpmuPublicParms::Rsa(rsa) if rsa.key_bits.value() == 2048 => KeyKind::Rsa2048,
                _ => return Err(Object::PUBLIC),
            };
            return Ok(Self::Asymmetric(kind, KeyUsage::Attestation(scheme)));
        }
        let hash = Service::hash(public.name_alg, 2)?;
        let fixed = TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT;
        let attrs = public.object_attributes;
        let (kernel, shell) = if public.auth_policy.is_empty() {
            (TpmaObject::USER_WITH_AUTH, TpmaObject::USER_WITH_AUTH)
        } else {
            if public.auth_policy.len() != hash.size() {
                return Err(Object::PUBLIC);
            }
            (
                TpmaObject::empty(),
                TpmaObject::ADMIN_WITH_POLICY | (attrs & TpmaObject::USER_WITH_AUTH),
            )
        };
        if ![kernel, kernel | fixed, shell | fixed | TpmaObject::NO_DA].contains(&attrs)
            || !matches!(&public.parameters, TpmuPublicParms::KeyedHash(parms) if parms.scheme.scheme == TpmAlgId::Null)
        {
            return Err(Object::PUBLIC);
        }
        Ok(Self::Sealed(hash))
    }

    fn validate_signing(public: &TpmtPublic, parent: PrimaryId) -> Result<Self, TpmRc> {
        let TpmuPublicParms::Ecc(parms) = &public.parameters else {
            return Err(Object::PUBLIC);
        };
        let expected = TpmsEccParms {
            scheme: TpmtEccScheme {
                scheme: TpmAlgId::Ecdsa,
                details: TpmuAsymScheme::Hash(TpmsSchemeHash {
                    hash_alg: SIGNING_HASH.into(),
                }),
            },
            curve_id: TpmEccCurve::NistP256,
            ..Default::default()
        };
        let attrs = TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::SIGN_ENCRYPT;
        if public.object_attributes != attrs
            || public.name_alg != SIGNING_HASH.into()
            || !public.auth_policy.is_empty()
            || *parms != expected
            || !matches!(public.unique, TpmuPublicId::Ecc(_))
        {
            return Err(Object::PUBLIC);
        }
        if !matches!(
            parent,
            PrimaryId {
                hierarchy: TpmRh::Owner,
                algorithm: KeyKind::EccP256,
                hash: TpmHash::Sha256,
                role: PrimaryRole::Storage { no_da: true },
            }
        ) {
            return Err(TpmRc::Fmt0(TpmRcBase::Parent));
        }
        Ok(Self::Asymmetric(KeyKind::EccP256, KeyUsage::Signing))
    }

    fn hash(self) -> TpmHash {
        match self {
            Self::Sealed(hash) => hash,
            Self::Asymmetric(_, KeyUsage::Attestation(scheme)) => scheme.hash(),
            Self::Asymmetric(_, KeyUsage::Signing) => SIGNING_HASH,
        }
    }

    fn create(
        self,
        public: &mut TpmtPublic,
        input: TpmsSensitiveCreate,
    ) -> Result<Zeroizing<Vec<u8>>, TpmRc> {
        if input.user_auth.len() > self.hash().size() {
            return Err(Service::SIZE);
        }
        match &public.unique {
            TpmuPublicId::KeyedHash(digest) if digest.is_empty() => (),
            TpmuPublicId::Rsa(modulus) if modulus.is_empty() => (),
            TpmuPublicId::Ecc(point) if point.x.is_empty() && point.y.is_empty() => (),
            _ => return Err(Object::PUBLIC),
        }
        match self {
            Self::Asymmetric(kind, _) => {
                if !input.data.is_empty() {
                    return Err(Service::SIZE);
                }
                let key = kind.generate()?;
                public.unique = kind.unique(&key)?;
                let der = Zeroizing::new(key.private_key_to_der().map_err(|_| Service::FAILURE)?);
                let size = tpm2_protocol::TpmSized::len(&input.user_auth) + der.len();
                let mut bytes = Zeroizing::new(vec![0; size]);
                let mut writer = TpmWriter::new(&mut bytes);
                input
                    .user_auth
                    .marshal(&mut writer)
                    .map_err(|_| Service::FAILURE)?;
                writer.write_bytes(&der).map_err(|_| Service::FAILURE)?;
                Ok(bytes)
            }
            Self::Sealed(hash) => {
                let TpmsSensitiveCreate { user_auth, data } = input;
                if data.is_empty() {
                    return Err(Service::SIZE);
                }
                let mut seed = Zeroizing::new([0; Service::MAX_DIGEST_SIZE]);
                let seed = &mut seed[..hash.size()];
                rand_bytes(seed).map_err(|_| Service::FAILURE)?;
                let unique = hash
                    .digest_tpm2b(&[seed, &data])
                    .map_err(|_| Service::FAILURE)?;
                public.unique = TpmuPublicId::KeyedHash(unique);
                let sensitive = Tpm2bSensitive {
                    inner: TpmtSensitive {
                        sensitive_type: TpmAlgId::KeyedHash,
                        auth_value: user_auth,
                        seed_value: Tpm2bDigest::try_from(&*seed).map_err(|_| Service::FAILURE)?,
                        sensitive: TpmuSensitiveComposite::Bits(data),
                    },
                };
                write_object(&sensitive).map_err(|_| Service::FAILURE)
            }
        }
    }

    fn load(self, unique: &TpmuPublicId, plaintext: &[u8]) -> Result<(AuthValue, Material), TpmRc> {
        match self {
            Self::Asymmetric(kind, usage) => {
                let (mut auth, der) =
                    Tpm2bAuth::unmarshal(plaintext).map_err(|_| WrappingKey::INTEGRITY)?;
                let value = AuthValue::from(&auth);
                auth.as_mut().zeroize();
                let key = PKey::private_key_from_der(der).map_err(|_| WrappingKey::INTEGRITY)?;
                if auth.len() > self.hash().size() || kind.unique(&key)? != *unique {
                    return Err(WrappingKey::INTEGRITY);
                }
                let material = match usage {
                    KeyUsage::Attestation(scheme) => Material::Attestation { key, scheme },
                    KeyUsage::Signing => Material::Signing(key),
                };
                Ok((value, material))
            }
            Self::Sealed(hash) => {
                let (sensitive, rest) =
                    Tpm2bSensitive::unmarshal(plaintext).map_err(|_| WrappingKey::INTEGRITY)?;
                let sensitive = &sensitive.inner;
                let TpmuSensitiveComposite::Bits(data) = &sensitive.sensitive else {
                    return Err(WrappingKey::INTEGRITY);
                };
                if !rest.is_empty()
                    || sensitive.seed_value.len() != hash.size()
                    || sensitive.auth_value.len() > hash.size()
                {
                    return Err(WrappingKey::INTEGRITY);
                }
                let digest = hash
                    .digest_tpm2b(&[&sensitive.seed_value, data])
                    .map_err(|_| Service::FAILURE)?;
                if *unique != TpmuPublicId::KeyedHash(digest) {
                    return Err(WrappingKey::INTEGRITY);
                }
                Ok((
                    AuthValue::from(&sensitive.auth_value),
                    Material::Sealed(Zeroizing::new(data.to_vec())),
                ))
            }
        }
    }
}

impl Child {
    pub(super) fn unseal(&self) -> Result<TpmUnsealResponse, TpmRc> {
        let Material::Sealed(data) = &self.material else {
            return Err(Service::indexed(TpmRcBase::Type, TpmRcIndex::Handle(1)));
        };
        let out_data =
            Tpm2bSensitiveData::try_from(data.as_slice()).map_err(|_| Service::FAILURE)?;
        Ok(TpmUnsealResponse {
            handles: [],
            out_data,
        })
    }
}

impl Primary {
    pub(super) fn create(
        &self,
        request: &mut TpmCreateCommand,
        pcrs: &Pcrs,
        locality: TpmLocality,
    ) -> Result<TpmCreateResponse, TpmRc> {
        let template = Template::validate(&request.in_public, self.id)?;
        let hash = template.hash();
        let parent = &self.public;
        let pcr_digest = pcrs.digest(&request.creation_pcr, 4, hash)?;
        let creation = TpmsCreationData {
            pcr_select: std::mem::take(&mut request.creation_pcr),
            pcr_digest,
            locality: TpmaLocality::from_bits_truncate(1 << u8::from(locality)),
            parent_name_alg: parent.out_public.name_alg,
            parent_name: parent.name,
            parent_qualified_name: parent.qualified_name,
            outside_info: request.outside_info,
        };
        let creation_hash = ObjectStore::creation_hash(&creation, hash)?;
        let plaintext = template.create(
            &mut request.in_public,
            std::mem::take(&mut request.in_sensitive.inner),
        )?;
        let name = tpm_make_name(&request.in_public).map_err(|_| Service::FAILURE)?;
        let out_private = WrappingKey::derive(self.id.hash, self.seed.as_ref(), &name)?
            .wrap_private(&plaintext)?;
        Ok(TpmCreateResponse {
            handles: [],
            out_private,
            out_public: std::mem::take(&mut request.in_public),
            creation_data: Tpm2bCreationData { inner: creation },
            creation_hash,
            creation_ticket: self.ticket(&name, &creation_hash)?,
        })
    }

    pub(super) fn load(&self, public: Tpm2bPublic, private: &[u8]) -> Result<Child, TpmRc> {
        let template = Template::validate(&public, self.id)?;
        let public = Object::describe(public.inner, &self.public.qualified_name)?;
        let plaintext =
            WrappingKey::derive(self.id.hash, self.seed.as_ref(), &public.name)?.unwrap(private)?;
        let (auth, material) = template.load(&public.out_public.unique, &plaintext)?;
        Ok(Child {
            parent: self.id,
            public,
            private: Zeroizing::new(private.into()),
            auth,
            material,
        })
    }
}
