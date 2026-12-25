// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Object, ObjectStore, Primary, PrimaryId, Service, Signer, wrapping::WrappingKey};
use std::rc::Rc;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmUnmarshal, TpmWriter,
    data::{Tpm2b, Tpm2bPublic, TpmRc, TpmRcBase, TpmRh, TpmsContext, TpmtPublic},
    frame::{
        TpmContextLoadCommand, TpmContextLoadResponse, TpmContextSaveCommand,
        TpmContextSaveResponse,
    },
};
use zeroize::Zeroizing;

impl PrimaryId {
    pub(super) fn read(hierarchy: TpmRh, bytes: &[u8]) -> Result<(Self, &[u8]), TpmRc> {
        let (template, rest) = TpmtPublic::unmarshal(bytes).map_err(|_| WrappingKey::INTEGRITY)?;
        Ok((Self::new(hierarchy, &template)?, rest))
    }
}

impl Object {
    pub(super) fn payload<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a [u8], TpmRc> {
        let mut writer = TpmWriter::new(buffer);
        let parent = match self {
            Self::Primary(primary) => primary.id,
            Self::Child(child) => child.parent,
            Self::Signer(signer) => {
                signer
                    .public
                    .out_public
                    .inner
                    .marshal(&mut writer)
                    .map_err(|_| Service::FAILURE)?;
                let len = writer.len();
                return Ok(&buffer[..len]);
            }
        };
        parent
            .template()?
            .marshal(&mut writer)
            .map_err(|_| Service::FAILURE)?;
        self.public()
            .out_public
            .marshal(&mut writer)
            .map_err(|_| Service::FAILURE)?;
        if let Self::Child(child) = self {
            writer
                .write_bytes(&child.private)
                .map_err(|_| Service::FAILURE)?;
        }
        let len = writer.len();
        Ok(&buffer[..len])
    }

    pub(super) fn restore(primary: &Rc<Primary>, payload: &[u8]) -> Result<Self, TpmRc> {
        let (public, private) =
            Tpm2bPublic::unmarshal(payload).map_err(|_| WrappingKey::INTEGRITY)?;
        if private.is_empty() {
            if public != primary.public.out_public {
                return Err(WrappingKey::INTEGRITY);
            }
            Ok(Self::Primary(Rc::clone(primary)))
        } else {
            Ok(Self::Child(Rc::new(primary.load(public, private)?)))
        }
    }
}
impl ObjectStore {
    pub(in crate::service) const MAX_CONTEXT: usize = 2048;
    fn context_binding(context: &TpmsContext) -> [u8; 16] {
        let mut binding = [0; 16];
        binding[..8].copy_from_slice(context.sequence.as_bytes());
        binding[8..12].copy_from_slice(context.saved_handle.as_bytes());
        binding[12..].copy_from_slice(&context.hierarchy.value().to_be_bytes());
        binding
    }

    pub(in crate::service) fn save_context(
        &mut self,
        request: TpmContextSaveCommand,
    ) -> Result<TpmContextSaveResponse, TpmRc> {
        let object = self
            .transient
            .get(&request.handles[0].value())
            .ok_or(TpmRc::Warn(TpmRcBase::ReferenceH0))?;
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(TpmRc::Fmt0(TpmRcBase::TooManyContexts))?;
        let mut context = TpmsContext {
            sequence: sequence.into(),
            saved_handle: Self::TRANSIENT_BASE.into(),
            hierarchy: object.hierarchy(),
            context_blob: Tpm2b::default(),
        };
        let mut buffer = Zeroizing::new([0; Self::MAX_CONTEXT]);
        let payload = object.payload(&mut buffer[..])?;
        let binding = Self::context_binding(&context);
        context.context_blob =
            WrappingKey::derive(TpmHash::Sha256, self.context_seed.as_ref(), &binding)?
                .wrap(payload)?;
        if context.len() > Self::MAX_CONTEXT {
            return Err(Service::FAILURE);
        }
        self.sequence = sequence;
        Ok(TpmContextSaveResponse {
            handles: [],
            context,
        })
    }

    pub(in crate::service) fn load_context(
        &mut self,
        request: &TpmContextLoadCommand,
    ) -> Result<TpmContextLoadResponse, TpmRc> {
        let context = &request.context;
        if context.len() > Self::MAX_CONTEXT {
            return Err(Service::SIZE);
        }
        let binding = Self::context_binding(context);
        let payload = WrappingKey::derive(TpmHash::Sha256, self.context_seed.as_ref(), &binding)?
            .unwrap(&context.context_blob)?;
        let (template, rest) =
            TpmtPublic::unmarshal(&payload).map_err(|_| WrappingKey::INTEGRITY)?;
        let handle = self.vacant_handle()?;
        let object = if rest.is_empty() {
            Object::Signer(Rc::new(Signer::new(template)?))
        } else {
            let id = PrimaryId::new(context.hierarchy, &template)?;
            let primary = self.primaries.get(&id).ok_or(WrappingKey::INTEGRITY)?;
            Object::restore(primary, rest)?
        };
        self.transient.insert(handle, object);
        Ok(TpmContextLoadResponse {
            handles: [handle.into()],
        })
    }
}
