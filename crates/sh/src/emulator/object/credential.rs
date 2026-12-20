// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    Emulator, KeyKind, ObjectStore, Primary, PrimaryRole, child::Material, wrapping::WrappingKey,
};
use openssl::{encrypt::Decrypter, hash::MessageDigest, rsa::Padding};
use tpm2_protocol::{
    data::{TpmRc, TpmRcBase, TpmRcIndex},
    frame::{TpmActivateCredentialCommand, TpmActivateCredentialResponse},
};
use zeroize::Zeroizing;

impl Primary {
    fn credential_seed(
        &self,
        encrypted: &[u8],
    ) -> Result<Zeroizing<[u8; Emulator::DIGEST_SIZE]>, TpmRc> {
        let invalid = Emulator::indexed(TpmRcBase::Value, TpmRcIndex::Parameter(2));
        let mut seed = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
        match self.id.algorithm {
            KeyKind::EccP256 => {
                let size = self.ecc_seed(encrypted, b"IDENTITY", seed.as_mut())?;
                if size != seed.len() {
                    return Err(invalid);
                }
            }
            KeyKind::Rsa2048 => {
                let mut plaintext = Zeroizing::new([0; 256]);
                if encrypted.len() != plaintext.len() {
                    return Err(invalid);
                }
                let mut ctx = Decrypter::new(&self.key).map_err(|_| Emulator::FAILURE)?;
                let md = MessageDigest::sha256();
                ctx.set_rsa_padding(Padding::PKCS1_OAEP)
                    .and_then(|()| ctx.set_rsa_oaep_md(md))
                    .and_then(|()| ctx.set_rsa_mgf1_md(md))
                    .and_then(|()| ctx.set_rsa_oaep_label(b"IDENTITY\0"))
                    .map_err(|_| Emulator::FAILURE)?;
                let size = ctx
                    .decrypt(encrypted, plaintext.as_mut())
                    .map_err(|_| invalid)?;
                if size != seed.len() {
                    return Err(invalid);
                }
                seed.copy_from_slice(&plaintext[..size]);
            }
        }
        Ok(seed)
    }
}

impl ObjectStore {
    pub(in crate::emulator) fn activate_credential(
        &self,
        request: &TpmActivateCredentialCommand,
    ) -> Result<TpmActivateCredentialResponse, TpmRc> {
        let [activate, key] = request.handles;
        let ak = self.child(activate)?;
        if !matches!(ak.material, Material::Attestation { .. }) {
            return Err(Emulator::indexed(TpmRcBase::Type, TpmRcIndex::Handle(1)));
        }
        let ek = self.parent(key)?;
        if ek.id.role != PrimaryRole::Endorsement {
            return Err(Emulator::indexed(TpmRcBase::Type, TpmRcIndex::Handle(2)));
        }
        let seed = ek.credential_seed(&request.secret)?;
        let wrapper = WrappingKey::derive(ek.id.hash, seed.as_ref(), &ak.public.name)?;
        Ok(TpmActivateCredentialResponse {
            handles: [],
            cert_info: wrapper.credential(&request.credential_blob)?,
        })
    }
}
