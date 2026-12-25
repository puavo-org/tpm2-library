// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::Result;
use openssl::symm::{Cipher, encrypt};
use tpm2_crypto::{KDF_LABEL_INTEGRITY, KDF_LABEL_STORAGE, TpmHash};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::TpmBuffer,
    constant::{MAX_DIGEST_SIZE, MAX_PRIVATE_SIZE, MAX_SYM_KEY_BYTES},
    data::{Tpm2bDigest, Tpm2bName, Tpm2bPrivate},
};
use zeroize::Zeroizing;

pub(super) struct OuterWrap {
    pub hash: TpmHash,
    pub cipher: Cipher,
}

impl OuterWrap {
    pub fn protect<const N: usize>(
        &self,
        seed: &[u8],
        name: &Tpm2bName,
        plaintext: &[u8],
    ) -> Result<TpmBuffer<N>> {
        let mut key = Zeroizing::new([0; MAX_SYM_KEY_BYTES]);
        let len = self.hash.kdfa_into(
            seed,
            KDF_LABEL_STORAGE,
            name.as_ref(),
            &[],
            self.cipher.key_len() * 8,
            &mut *key,
        )?;
        let encrypted = encrypt(self.cipher, &key[..len], Some(&[0; 16]), plaintext)?;
        let mut integrity = Zeroizing::new([0; MAX_DIGEST_SIZE]);
        let len = self.hash.kdfa_into(
            seed,
            KDF_LABEL_INTEGRITY,
            &[],
            &[],
            self.hash.size() * 8,
            &mut *integrity,
        )?;
        let mut mac = [0; MAX_DIGEST_SIZE];
        let len = self
            .hash
            .hmac_into(&integrity[..len], &[&encrypted, name.as_ref()], &mut mac)?;
        let mut header = [0; Tpm2bDigest::SIZE];
        let mut writer = TpmWriter::new(&mut header);
        Tpm2bDigest::try_from(&mac[..len])?.marshal(&mut writer)?;
        let mut blob = TpmBuffer::try_from(writer.as_bytes())?;
        blob.try_extend_from_slice(&encrypted)?;
        Ok(blob)
    }

    pub fn protect_private(
        &self,
        seed: &[u8],
        name: &Tpm2bName,
        plaintext: &[u8],
    ) -> Result<Tpm2bPrivate> {
        let buffer = Zeroizing::new(self.protect::<MAX_PRIVATE_SIZE>(seed, name, plaintext)?);
        Ok(Tpm2bPrivate::try_from(buffer.as_ref())?)
    }
}
