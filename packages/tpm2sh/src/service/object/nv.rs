// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{KeyKind, ObjectStore, Primary, Service};
use crate::{
    command::{ECC_EK_CERT, RSA_EK_CERT},
    io::write_object,
};
use anyhow::{Result, ensure};
use openssl::{sha::sha256, x509::X509};
use tpm2_protocol::{
    constant::MAX_NV_BUFFER_SIZE,
    data::{
        Tpm2bName, Tpm2bNvPublic, TpmAlgId, TpmRc, TpmRcBase, TpmRcIndex, TpmRh, TpmaNv,
        TpmsNvPublic,
    },
    frame::{TpmNvReadCommand, TpmNvReadPublicCommand, TpmNvReadPublicResponse, TpmNvReadResponse},
};

pub(super) struct Certificate {
    pub(super) der: Vec<u8>,
    public: TpmNvReadPublicResponse,
}

impl KeyKind {
    pub(super) fn certificate_index(self) -> u32 {
        match self {
            Self::Rsa2048 => RSA_EK_CERT,
            Self::EccP256 => ECC_EK_CERT,
        }
    }
}

impl ObjectStore {
    pub(in crate::service) const NV_INDEX_MAX: u16 = 4096;

    pub(super) fn install_certificate(&mut self, primary: &Primary, der: Vec<u8>) -> Result<()> {
        let size = u16::try_from(der.len())?;
        ensure!(
            size <= Self::NV_INDEX_MAX,
            "EK certificate exceeds NV index size"
        );
        let cert = X509::from_der(&der)?;
        ensure!(
            cert.to_der()? == der && cert.public_key()?.public_eq(&primary.key),
            "invalid or mismatched EK certificate"
        );
        let index = primary.id.algorithm.certificate_index();
        let inner = TpmsNvPublic {
            nv_index: index.into(),
            name_alg: TpmAlgId::Sha256,
            attributes: TpmaNv::PLATFORMCREATE
                | TpmaNv::PPWRITE
                | TpmaNv::WRITEDEFINE
                | TpmaNv::WRITELOCKED
                | TpmaNv::AUTHREAD
                | TpmaNv::OWNERREAD
                | TpmaNv::NO_DA
                | TpmaNv::WRITTEN,
            data_size: size.into(),
            ..Default::default()
        };
        let mut nv_name = Tpm2bName::try_from(inner.name_alg.value().to_be_bytes().as_slice())?;
        nv_name.try_extend_from_slice(&sha256(write_object(&inner)?.as_slice()))?;
        let public = TpmNvReadPublicResponse {
            handles: [],
            nv_public: Tpm2bNvPublic { inner },
            nv_name,
        };
        self.certificates.insert(index, Certificate { der, public });
        Ok(())
    }

    pub(in crate::service) fn nv_count(&self) -> Result<u32, TpmRc> {
        u32::try_from(self.certificates.len()).map_err(|_| Service::FAILURE)
    }

    fn certificate(&self, index: u32, number: u8) -> Result<&Certificate, TpmRc> {
        self.certificates.get(&index).ok_or(Service::indexed(
            TpmRcBase::Handle,
            TpmRcIndex::Handle(number),
        ))
    }

    pub(in crate::service) fn nv_name(&self, index: u32) -> Result<&Tpm2bName, TpmRc> {
        Ok(&self.certificate(index, 2)?.public.nv_name)
    }

    pub(in crate::service) fn nv_read_public(
        &self,
        request: TpmNvReadPublicCommand,
    ) -> Result<TpmNvReadPublicResponse, TpmRc> {
        Ok(self
            .certificate(request.handles[0].value(), 1)?
            .public
            .clone())
    }

    pub(in crate::service) fn nv_read(
        &self,
        request: TpmNvReadCommand,
    ) -> Result<TpmNvReadResponse, TpmRc> {
        let [auth, index] = request.handles;
        let cert = self.certificate(index.value(), 2)?;
        if auth != index && auth.value() != TpmRh::Owner.value() {
            return Err(TpmRc::Fmt0(TpmRcBase::NvAuthorization));
        }
        let offset = usize::from(request.offset.value());
        let size = usize::from(request.size.value());
        if size > MAX_NV_BUFFER_SIZE {
            return Err(Service::SIZE);
        }
        let data = cert
            .der
            .get(offset..offset + size)
            .ok_or(TpmRc::Fmt0(TpmRcBase::NvRange))?;
        Ok(TpmNvReadResponse {
            handles: [],
            data: data.try_into().map_err(|_| Service::SIZE)?,
        })
    }
}
