// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod child;
mod context;
mod credential;
mod nv;
mod persistence;
mod provision;
mod quote;
mod salt;
mod signer;
mod wrapping;

use self::{child::Child, quote::Clock, signer::Signer};

use super::{Emulator, PcrBank, session::AuthValue};
use crate::command::{CreatePrimary, default_symmetric, storage_primary_template};
use openssl::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::{PKey, Private},
    rand::rand_bytes,
    rsa::Rsa,
};
use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    rc::Rc,
};
use tpm2_crypto::{TpmEccExternalKey, TpmHash, tpm_make_name};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::{TpmBuffer, TpmHandle},
    data::{
        Tpm2bCreationData, Tpm2bDigest, Tpm2bName, Tpm2bPublic, TpmAlgId, TpmHt, TpmRc, TpmRcBase,
        TpmRcIndex, TpmRh, TpmSt, TpmSu, TpmaLocality, TpmaObject, TpmsCreationData, TpmsRsaParms,
        TpmtPublic, TpmtTkCreation, TpmuPublicId, TpmuPublicParms,
    },
    frame::{
        TpmCreateCommand, TpmCreatePrimaryCommand, TpmCreatePrimaryResponse, TpmCreateResponse,
        TpmEvictControlCommand, TpmEvictControlResponse, TpmLoadCommand, TpmLoadResponse,
        TpmReadPublicCommand, TpmReadPublicResponse, TpmUnsealCommand, TpmUnsealResponse,
    },
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum KeyKind {
    EccP256,
    Rsa2048,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PrimaryRole {
    Storage { no_da: bool },
    Endorsement,
}

impl PrimaryRole {
    fn from_template(hierarchy: TpmRh, attributes: TpmaObject) -> Self {
        if hierarchy == TpmRh::Endorsement && attributes.contains(TpmaObject::ADMIN_WITH_POLICY) {
            Self::Endorsement
        } else {
            Self::Storage {
                no_da: attributes.contains(TpmaObject::NO_DA),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct PrimaryId {
    hierarchy: TpmRh,
    algorithm: KeyKind,
    hash: TpmHash,
    role: PrimaryRole,
}

impl PrimaryId {
    fn new(hierarchy: TpmRh, public: &TpmtPublic) -> Result<Self, TpmRc> {
        let id = Self {
            hierarchy,
            algorithm: match public.object_type {
                TpmAlgId::Ecc => KeyKind::EccP256,
                TpmAlgId::Rsa => KeyKind::Rsa2048,
                _ => return Err(Object::PUBLIC),
            },
            hash: Emulator::hash(public.name_alg, 2)?,
            role: PrimaryRole::from_template(hierarchy, public.object_attributes),
        };
        if *public != id.template()? {
            return Err(Object::PUBLIC);
        }
        Ok(id)
    }

    fn template(self) -> Result<TpmtPublic, TpmRc> {
        let mut template = storage_primary_template();
        template.name_alg = self.hash.into();
        if let PrimaryRole::Storage { no_da: false } = self.role {
            template.object_attributes &= !TpmaObject::NO_DA;
        }
        if self.algorithm == KeyKind::Rsa2048 {
            template.object_type = TpmAlgId::Rsa;
            template.parameters = TpmuPublicParms::Rsa(TpmsRsaParms {
                symmetric: default_symmetric(),
                key_bits: 2048.into(),
                ..Default::default()
            });
            template.unique = TpmuPublicId::Rsa(TpmBuffer::default());
        }
        if self.role == PrimaryRole::Endorsement {
            if self.hash != TpmHash::Sha256 {
                return Err(Object::PUBLIC);
            }
            template.object_attributes &= !(TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA);
            template.object_attributes |= TpmaObject::ADMIN_WITH_POLICY;
            template.auth_policy =
                Emulator::endorsement_policy(self.hash, &[0; Emulator::DIGEST_SIZE], &[])?;
            template.unique =
                CreatePrimary::ek_unique(template.object_type).map_err(|_| Emulator::FAILURE)?;
        }
        Ok(template)
    }
}

struct Primary {
    id: PrimaryId,
    auth: AuthValue,
    public: TpmReadPublicResponse,
    key: PKey<Private>,
    proof: Zeroizing<[u8; Emulator::DIGEST_SIZE]>,
    seed: Zeroizing<[u8; Emulator::DIGEST_SIZE]>,
}

fn ticket_digest(
    proof: &[u8; Emulator::DIGEST_SIZE],
    tag: TpmSt,
    first: &[u8],
    second: &[u8],
) -> Result<Tpm2bDigest, TpmRc> {
    let mut mac = [0; Emulator::DIGEST_SIZE];
    let len = TpmHash::Sha256
        .hmac_into(
            proof,
            &[&tag.value().to_be_bytes(), first, second],
            &mut mac,
        )
        .map_err(|_| Emulator::FAILURE)?;
    Tpm2bDigest::try_from(&mac[..len]).map_err(|_| Emulator::FAILURE)
}

impl KeyKind {
    fn generate(self) -> Result<PKey<Private>, TpmRc> {
        match self {
            Self::EccP256 => EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
                .and_then(|group| EcKey::generate(&group))
                .and_then(PKey::from_ec_key),
            Self::Rsa2048 => Rsa::generate(2048).and_then(PKey::from_rsa),
        }
        .map_err(|_| Emulator::FAILURE)
    }

    fn unique(self, key: &PKey<Private>) -> Result<TpmuPublicId, TpmRc> {
        Ok(match self {
            Self::EccP256 => {
                let ecc = TpmEccExternalKey::try_from(key).map_err(|_| Emulator::FAILURE)?;
                TpmuPublicId::Ecc(*ecc.unique())
            }
            Self::Rsa2048 => {
                let modulus = key.rsa().map_err(|_| Emulator::FAILURE)?.n().to_vec();
                let unique = modulus
                    .as_slice()
                    .try_into()
                    .map_err(|_| Emulator::FAILURE)?;
                TpmuPublicId::Rsa(unique)
            }
        })
    }
}

impl Primary {
    fn generate(id: PrimaryId) -> Result<Self, TpmRc> {
        let key = id.algorithm.generate()?;
        let mut proof = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
        rand_bytes(proof.as_mut()).map_err(|_| Emulator::FAILURE)?;
        let mut seed = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
        rand_bytes(seed.as_mut()).map_err(|_| Emulator::FAILURE)?;
        Self::new(id, key, proof, seed)
    }

    fn new(
        id: PrimaryId,
        key: PKey<Private>,
        proof: Zeroizing<[u8; Emulator::DIGEST_SIZE]>,
        seed: Zeroizing<[u8; Emulator::DIGEST_SIZE]>,
    ) -> Result<Self, TpmRc> {
        let mut public = id.template()?;
        public.unique = id.algorithm.unique(&key)?;
        let public = Object::describe(public, &id.hierarchy.value().to_be_bytes())?;
        Ok(Self {
            id,
            auth: AuthValue::default(),
            public,
            key,
            proof,
            seed,
        })
    }

    fn ticket(&self, name: &Tpm2bName, hash: &Tpm2bDigest) -> Result<TpmtTkCreation, TpmRc> {
        let tag = TpmSt::Creation;
        let digest = if self.id.hierarchy == TpmRh::Null {
            Tpm2bDigest::default()
        } else {
            ticket_digest(&self.proof, tag, name, hash)?
        };
        Ok(TpmtTkCreation {
            tag,
            hierarchy: self.id.hierarchy,
            digest,
        })
    }
}

#[derive(Clone)]
enum Object {
    Primary(Rc<Primary>),
    Child(Rc<Child>),
    Signer(Rc<Signer>),
}

impl Object {
    const PUBLIC: TpmRc = Emulator::indexed(TpmRcBase::Value, TpmRcIndex::Parameter(2));

    fn hierarchy(&self) -> TpmRh {
        match self {
            Self::Primary(primary) => primary.id.hierarchy,
            Self::Child(child) => child.parent.hierarchy,
            Self::Signer(_) => TpmRh::Owner,
        }
    }

    fn public(&self) -> &TpmReadPublicResponse {
        match self {
            Self::Primary(primary) => &primary.public,
            Self::Child(child) => &child.public,
            Self::Signer(signer) => &signer.public,
        }
    }

    fn describe(public: TpmtPublic, parent: &[u8]) -> Result<TpmReadPublicResponse, TpmRc> {
        let name = tpm_make_name(&public).map_err(|_| Emulator::FAILURE)?;
        let mut qualified = [0; 2 + Emulator::MAX_DIGEST_SIZE];
        qualified[..2].copy_from_slice(&public.name_alg.value().to_be_bytes());
        let len = Emulator::hash(public.name_alg, 2)?
            .digest_into(&[parent, &name], &mut qualified[2..])
            .map_err(|_| Emulator::FAILURE)?;
        Ok(TpmReadPublicResponse {
            handles: [],
            out_public: Tpm2bPublic { inner: public },
            name,
            qualified_name: Tpm2bName::try_from(&qualified[..2 + len])
                .map_err(|_| Emulator::FAILURE)?,
        })
    }
}

#[derive(Default)]
pub(super) struct ObjectStore {
    primaries: HashMap<PrimaryId, Rc<Primary>>,
    certificates: BTreeMap<u32, nv::Certificate>,
    transient: BTreeMap<u32, Object>,
    persistent: BTreeMap<u32, Object>,
    pub(super) dirty: bool,
    context_seed: Zeroizing<[u8; Emulator::DIGEST_SIZE]>,
    verification_proof: Option<Zeroizing<[u8; Emulator::DIGEST_SIZE]>>,
    sequence: u64,
    clock: Clock,
}

impl ObjectStore {
    pub(super) const TRANSIENT_LIMIT: u32 = 3;
    pub(super) const PERSISTENT_LIMIT: u32 = 7;
    const TRANSIENT_BASE: u32 = (TpmHt::Transient as u32) << 24;
    const HIERARCHY: TpmRc = Emulator::indexed(TpmRcBase::Hierarchy, TpmRcIndex::Handle(1));

    pub(super) fn startup(&mut self, startup: TpmSu) -> Result<(), TpmRc> {
        if startup == TpmSu::Clear {
            let mut seed = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
            rand_bytes(seed.as_mut()).map_err(|_| Emulator::FAILURE)?;
            self.context_seed = seed;
            self.sequence = 0;
            self.primaries.retain(|id, _| id.hierarchy != TpmRh::Null);
            let resets = &mut self.clock.reset_count;
            *resets = resets.checked_add(1).ok_or(Emulator::FAILURE)?;
            self.clock.restart_count = 0;
            self.dirty = true;
        } else {
            let restarts = &mut self.clock.restart_count;
            *restarts = restarts.checked_add(1).ok_or(Emulator::FAILURE)?;
        }
        self.transient.clear();
        Ok(())
    }

    pub(super) fn transient_available(&self) -> Result<u32, TpmRc> {
        Ok(Self::TRANSIENT_LIMIT
            - u32::try_from(self.transient.len()).map_err(|_| Emulator::FAILURE)?)
    }

    pub(super) fn persistent_count(&self) -> Result<u32, TpmRc> {
        u32::try_from(self.persistent.len()).map_err(|_| Emulator::FAILURE)
    }

    pub(super) fn handles(&self, start: u32) -> impl Iterator<Item = u32> + '_ {
        let class = TpmHt::from_handle(start);
        self.transient
            .keys()
            .chain(self.persistent.keys())
            .chain(self.certificates.keys())
            .copied()
            .filter(move |&handle| TpmHt::from_handle(handle) == class)
    }

    fn vacant_handle(&self) -> Result<u32, TpmRc> {
        (Self::TRANSIENT_BASE..Self::TRANSIENT_BASE + Self::TRANSIENT_LIMIT)
            .find(|h| !self.transient.contains_key(h))
            .ok_or(TpmRc::Warn(TpmRcBase::ObjectMemory))
    }

    fn get(&self, handle: TpmHandle) -> Result<&Object, TpmRc> {
        self.transient
            .get(&handle.value())
            .or_else(|| self.persistent.get(&handle.value()))
            .ok_or(TpmRc::Warn(TpmRcBase::ReferenceH0))
    }

    fn parent(&self, handle: TpmHandle) -> Result<&Primary, TpmRc> {
        match self.get(handle)? {
            Object::Primary(primary) => Ok(primary),
            Object::Child(_) | Object::Signer(_) => Err(TpmRc::Fmt0(TpmRcBase::Parent)),
        }
    }

    fn creation_hash(creation: &TpmsCreationData, hash: TpmHash) -> Result<Tpm2bDigest, TpmRc> {
        let mut bytes = [0; TpmsCreationData::SIZE];
        let mut writer = TpmWriter::new(&mut bytes);
        creation
            .marshal(&mut writer)
            .map_err(|_| Emulator::FAILURE)?;
        hash.digest_tpm2b(&[writer.as_bytes()])
            .map_err(|_| Emulator::FAILURE)
    }
    pub(super) fn create_primary(
        &mut self,
        request: &TpmCreatePrimaryCommand,
        pcrs: &PcrBank,
        locality: u8,
    ) -> Result<TpmCreatePrimaryResponse, TpmRc> {
        let Ok(hierarchy @ (TpmRh::Owner | TpmRh::Endorsement | TpmRh::Platform | TpmRh::Null)) =
            TpmRh::try_from(request.handles[0].value())
        else {
            return Err(Self::HIERARCHY);
        };
        if request.in_sensitive != tpm2_protocol::data::Tpm2bSensitiveCreate::default() {
            return Err(Emulator::VALUE);
        }
        let id = PrimaryId::new(hierarchy, &request.in_public)?;
        let handle = self.vacant_handle()?;
        let parent = Tpm2bName::try_from(hierarchy.value().to_be_bytes().as_slice())
            .map_err(|_| Emulator::FAILURE)?;
        let creation = TpmsCreationData {
            pcr_select: request.creation_pcr,
            pcr_digest: pcrs.digest(&request.creation_pcr, 4, id.hash)?,
            locality: TpmaLocality::from_bits_truncate(1 << locality),
            parent_name_alg: TpmAlgId::Null,
            parent_name: parent,
            parent_qualified_name: parent,
            outside_info: request.outside_info,
        };
        let creation_hash = Self::creation_hash(&creation, id.hash)?;
        let primary = match self.primaries.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let primary = Primary::generate(id)?;
                self.dirty |= hierarchy != TpmRh::Null;
                entry.insert(Rc::new(primary))
            }
        };
        let public = &primary.public;
        let creation_ticket = primary.ticket(&public.name, &creation_hash)?;
        self.transient
            .insert(handle, Object::Primary(Rc::clone(primary)));
        Ok(TpmCreatePrimaryResponse {
            handles: [handle.into()],
            out_public: public.out_public.clone(),
            creation_data: Tpm2bCreationData { inner: creation },
            creation_hash,
            creation_ticket,
            name: public.name,
        })
    }

    pub(super) fn create(
        &self,
        request: &mut TpmCreateCommand,
        pcrs: &PcrBank,
        locality: u8,
    ) -> Result<TpmCreateResponse, TpmRc> {
        let parent = self.parent(request.handles[0])?;
        self.vacant_handle()?;
        parent.create(request, pcrs, locality)
    }

    pub(super) fn load(&mut self, request: TpmLoadCommand) -> Result<TpmLoadResponse, TpmRc> {
        let parent = self.parent(request.handles[0])?;
        let handle = self.vacant_handle()?;
        let child = parent.load(request.in_public, &request.in_private)?;
        let name = child.public.name;
        self.transient.insert(handle, Object::Child(Rc::new(child)));
        Ok(TpmLoadResponse {
            handles: [handle.into()],
            name,
        })
    }

    pub(super) fn name(&self, handle: TpmHandle) -> Result<&Tpm2bName, TpmRc> {
        Ok(&self.get(handle)?.public().name)
    }

    fn child(&self, handle: TpmHandle) -> Result<&Child, TpmRc> {
        match self.get(handle)? {
            Object::Child(child) => Ok(child),
            Object::Primary(_) | Object::Signer(_) => {
                Err(Emulator::indexed(TpmRcBase::Type, TpmRcIndex::Handle(1)))
            }
        }
    }

    pub(super) fn object_auth(
        &self,
        handle: TpmHandle,
        number: u8,
    ) -> Result<(&TpmReadPublicResponse, &AuthValue), TpmRc> {
        let object = self.get(handle).map_err(|rc| {
            if number == 2 {
                TpmRc::Warn(TpmRcBase::ReferenceH1)
            } else {
                rc
            }
        })?;
        match object {
            Object::Child(child) => Ok((&child.public, &child.auth)),
            Object::Primary(primary) => Ok((&primary.public, &primary.auth)),
            Object::Signer(_) => Err(Emulator::indexed(
                TpmRcBase::Type,
                TpmRcIndex::Handle(number),
            )),
        }
    }

    pub(super) fn unseal(&self, request: TpmUnsealCommand) -> Result<TpmUnsealResponse, TpmRc> {
        self.child(request.handles[0])?.unseal()
    }

    pub(super) fn read_public(
        &self,
        request: TpmReadPublicCommand,
    ) -> Result<TpmReadPublicResponse, TpmRc> {
        Ok(self.get(request.handles[0])?.public().clone())
    }

    fn authority(target: u32) -> Result<TpmRh, TpmRc> {
        Ok(match target {
            0x8100_0000..=0x817f_ffff => TpmRh::Owner,
            0x8180_0000..=0x81ff_ffff => TpmRh::Platform,
            _ => {
                return Err(Emulator::indexed(
                    TpmRcBase::Range,
                    TpmRcIndex::Parameter(1),
                ));
            }
        })
    }

    pub(super) fn evict_control(
        &mut self,
        request: &TpmEvictControlCommand,
    ) -> Result<TpmEvictControlResponse, TpmRc> {
        let [auth, object] = request.handles.map(TpmHandle::value);
        let target = request.persistent_handle.value();
        let authority = Self::authority(target)?;
        if auth != authority.value() {
            return Err(Self::HIERARCHY);
        }
        if let Some(loaded) = self.transient.get(&object) {
            if matches!(loaded, Object::Signer(_)) {
                return Err(Emulator::indexed(
                    TpmRcBase::Attributes,
                    TpmRcIndex::Handle(2),
                ));
            }
            let hierarchy = loaded.hierarchy();
            if hierarchy == TpmRh::Null
                || (hierarchy == TpmRh::Platform) != (authority == TpmRh::Platform)
            {
                return Err(Emulator::indexed(
                    TpmRcBase::Hierarchy,
                    TpmRcIndex::Handle(2),
                ));
            }
            if self.persistent.contains_key(&target) {
                return Err(TpmRc::Fmt0(TpmRcBase::NvDefined));
            }
            if self.persistent.len() >= Self::PERSISTENT_LIMIT as usize {
                return Err(TpmRc::Fmt0(TpmRcBase::NvSpace));
            }
            self.persistent.insert(target, loaded.clone());
        } else if self.persistent.contains_key(&object) {
            if target != object {
                return Err(Emulator::VALUE);
            }
            self.persistent.remove(&object);
        } else {
            return Err(TpmRc::Warn(TpmRcBase::ReferenceH1));
        }
        self.dirty = true;
        Ok(TpmEvictControlResponse::default())
    }

    pub(super) fn flush(&mut self, handle: u32) -> Result<(), TpmRc> {
        self.transient.remove(&handle).ok_or(Emulator::indexed(
            TpmRcBase::Handle,
            TpmRcIndex::Parameter(1),
        ))?;
        Ok(())
    }
}
