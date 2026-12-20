// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, Object, ObjectStore, Primary};
use openssl::{
    bn::BigNum,
    derive::Deriver,
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::{PKey, Public},
};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::TpmHandle,
    data::{TpmRc, TpmRcBase, TpmRcIndex, TpmsEccPoint, TpmuPublicId},
};
use zeroize::Zeroizing;

impl Object {
    pub(super) fn p256_key(point: &TpmsEccPoint) -> Result<EcKey<Public>, TpmRc> {
        let invalid = Emulator::indexed(TpmRcBase::EccPoint, TpmRcIndex::Parameter(2));
        if point.x.len() != 32 || point.y.len() != 32 {
            return Err(invalid);
        }
        let group =
            EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| Emulator::FAILURE)?;
        let x = BigNum::from_slice(&point.x).map_err(|_| Emulator::FAILURE)?;
        let y = BigNum::from_slice(&point.y).map_err(|_| Emulator::FAILURE)?;
        let key = EcKey::from_public_key_affine_coordinates(&group, &x, &y).map_err(|_| invalid)?;
        key.check_key().map_err(|_| invalid)?;
        Ok(key)
    }
}

impl ObjectStore {
    pub(in crate::emulator) fn salt(
        &self,
        handle: TpmHandle,
        encrypted: &[u8],
        output: &mut [u8],
    ) -> Result<usize, TpmRc> {
        self.parent(handle)?.ecc_seed(encrypted, b"SECRET", output)
    }
}

impl Primary {
    pub(super) fn ecc_seed(
        &self,
        encrypted: &[u8],
        label: &[u8],
        output: &mut [u8],
    ) -> Result<usize, TpmRc> {
        let invalid = Emulator::indexed(TpmRcBase::Value, TpmRcIndex::Parameter(2));
        let TpmuPublicId::Ecc(public) = &self.public.out_public.unique else {
            return Err(Emulator::indexed(TpmRcBase::Type, TpmRcIndex::Handle(1)));
        };
        let (point, tail) = TpmsEccPoint::unmarshal(encrypted).map_err(|_| invalid)?;
        if !tail.is_empty() {
            return Err(invalid);
        }
        let peer = PKey::from_ec_key(Object::p256_key(&point)?).map_err(|_| Emulator::FAILURE)?;
        let mut deriver = Deriver::new(&self.key).map_err(|_| Emulator::FAILURE)?;
        deriver.set_peer(&peer).map_err(|_| invalid)?;
        let mut z = Zeroizing::new([0; 32]);
        let len = deriver.derive(z.as_mut()).map_err(|_| Emulator::FAILURE)?;
        let salt_hash = self.id.hash;
        salt_hash
            .kdfe_into(
                &z[..len],
                label,
                &point.x,
                &public.x,
                salt_hash.size() * 8,
                output,
            )
            .map_err(|_| Emulator::FAILURE)
    }
}
