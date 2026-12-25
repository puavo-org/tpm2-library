// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Service;
use openssl::{
    rand::rand_bytes,
    symm::{Cipher, decrypt, encrypt},
};
use tpm2_crypto::{KDF_LABEL_INTEGRITY, KDF_LABEL_STORAGE, TpmCryptoError, TpmHash};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::{Tpm2b, TpmBuffer},
    constant::MAX_PRIVATE_SIZE,
    data::{Tpm2bDigest, Tpm2bIv, Tpm2bPrivate, TpmRc, TpmRcBase, TpmRcIndex},
};
use zeroize::Zeroizing;

pub(super) struct WrappingKey<'a> {
    hash: TpmHash,
    binding: &'a [u8],
    storage: Zeroizing<[u8; 16]>,
    integrity: Zeroizing<[u8; Service::MAX_DIGEST_SIZE]>,
}

impl<'a> WrappingKey<'a> {
    pub(super) const INTEGRITY: TpmRc =
        Service::indexed(TpmRcBase::Integrity, TpmRcIndex::Parameter(1));

    pub(super) fn derive(hash: TpmHash, seed: &[u8], binding: &'a [u8]) -> Result<Self, TpmRc> {
        let mut storage = Zeroizing::new([0; 16]);
        let mut integrity = Zeroizing::new([0; Service::MAX_DIGEST_SIZE]);
        hash.kdfa_into(seed, KDF_LABEL_STORAGE, binding, &[], 128, &mut *storage)
            .map_err(|_| Service::FAILURE)?;
        hash.kdfa_into(
            seed,
            KDF_LABEL_INTEGRITY,
            &[],
            &[],
            hash.size() * 8,
            &mut *integrity,
        )
        .map_err(|_| Service::FAILURE)?;
        Ok(Self {
            hash,
            binding,
            storage,
            integrity,
        })
    }

    fn integrity(&self) -> &[u8] {
        &self.integrity[..self.hash.size()]
    }

    pub(super) fn wrap<const N: usize>(&self, plaintext: &[u8]) -> Result<TpmBuffer<N>, TpmRc> {
        let mut iv = [0; 16];
        rand_bytes(&mut iv).map_err(|_| Service::FAILURE)?;
        let ciphertext = encrypt(
            Cipher::aes_128_cfb128(),
            self.storage.as_ref(),
            Some(&iv),
            plaintext,
        )
        .map_err(|_| Service::FAILURE)?;
        let iv = Tpm2bIv::try_from(iv.as_slice()).map_err(|_| Service::FAILURE)?;
        let mut iv_bytes = [0; Tpm2bIv::SIZE];
        let mut writer = TpmWriter::new(&mut iv_bytes);
        iv.marshal(&mut writer).map_err(|_| Service::FAILURE)?;
        let iv = writer.as_bytes();
        let mut mac = [0; Service::MAX_DIGEST_SIZE];
        let len = self
            .hash
            .hmac_into(self.integrity(), &[iv, &ciphertext, self.binding], &mut mac)
            .map_err(|_| Service::FAILURE)?;
        let mac = Tpm2bDigest::try_from(&mac[..len]).map_err(|_| Service::FAILURE)?;
        let mut header = [0; Tpm2bDigest::SIZE + Tpm2bIv::SIZE];
        let mut writer = TpmWriter::new(&mut header);
        mac.marshal(&mut writer).map_err(|_| Service::FAILURE)?;
        writer.write_bytes(iv).map_err(|_| Service::FAILURE)?;
        let mut wrapped = TpmBuffer::try_from(writer.as_bytes()).map_err(|_| Service::FAILURE)?;
        wrapped
            .try_extend_from_slice(&ciphertext)
            .map_err(|_| Service::FAILURE)?;
        Ok(wrapped)
    }

    pub(super) fn wrap_private(&self, plaintext: &[u8]) -> Result<Tpm2bPrivate, TpmRc> {
        let buffer = Zeroizing::new(self.wrap::<MAX_PRIVATE_SIZE>(plaintext)?);
        Tpm2bPrivate::try_from(buffer.as_ref()).map_err(|_| Service::FAILURE)
    }

    fn authenticated_body<'b>(&self, wrapped: &'b [u8]) -> Result<&'b [u8], TpmRc> {
        let (mac, body) = Tpm2b::<{ Service::MAX_DIGEST_SIZE }>::cast_prefix(wrapped)
            .map_err(|_| Self::INTEGRITY)?;
        self.hash
            .hmac_verify(self.integrity(), &[body, self.binding], mac.data())
            .map_err(|err| match err {
                TpmCryptoError::MacMismatch => Self::INTEGRITY,
                _ => Service::FAILURE,
            })?;
        Ok(body)
    }

    pub(super) fn credential(&self, blob: &[u8]) -> Result<Tpm2bDigest, TpmRc> {
        let ciphertext = self.authenticated_body(blob)?;
        let plaintext = self.decrypt(&[0; 16], ciphertext)?;
        let value =
            Tpm2b::<{ Service::DIGEST_SIZE }>::cast(&plaintext).map_err(|_| Service::SIZE)?;
        Tpm2bDigest::try_from(value.data()).map_err(|_| Service::SIZE)
    }

    pub(super) fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmRc> {
        let body = self.authenticated_body(wrapped)?;
        let (iv, ciphertext) = Tpm2b::<16>::cast_prefix(body).map_err(|_| Self::INTEGRITY)?;
        if iv.size() != 16 {
            return Err(Self::INTEGRITY);
        }
        self.decrypt(iv.data(), ciphertext)
    }

    fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmRc> {
        decrypt(
            Cipher::aes_128_cfb128(),
            self.storage.as_ref(),
            Some(iv),
            ciphertext,
        )
        .map(Zeroizing::new)
        .map_err(|_| Service::FAILURE)
    }
}
