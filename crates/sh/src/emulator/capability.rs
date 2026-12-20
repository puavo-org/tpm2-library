// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, ObjectStore, PcrBank, SessionStore};
use tpm2_protocol::{
    basic::TpmList,
    constant::{MAX_BUFFER_SIZE, TPM_MAX_COMMAND_SIZE},
    data::{
        TpmAlgId, TpmCap, TpmCc, TpmEccCurve, TpmHt, TpmPt, TpmRc, TpmaAlgorithm, TpmaCc,
        TpmsAlgProperty, TpmsCapabilityData, TpmsTaggedProperty, TpmuCapabilities,
    },
    frame::{TpmGetCapabilityCommand, TpmGetCapabilityResponse},
};

impl Emulator {
    const PCR_WRITE: u32 = TpmaCc::NV.bits() | (1 << 25);
    const COMMANDS: &[(TpmCc, u32)] = &[
        (TpmCc::EvictControl, TpmaCc::NV.bits() | (2 << 25)),
        (TpmCc::CreatePrimary, TpmaCc::R_HANDLE.bits() | (1 << 25)),
        (TpmCc::PcrEvent, Self::PCR_WRITE),
        (TpmCc::PcrReset, Self::PCR_WRITE),
        (TpmCc::SelfTest, TpmaCc::NV.bits()),
        (TpmCc::Startup, TpmaCc::NV.bits()),
        (TpmCc::Shutdown, TpmaCc::NV.bits()),
        (TpmCc::PolicySecret, 2 << 25),
        (TpmCc::Create, 1 << 25),
        (TpmCc::Load, TpmaCc::R_HANDLE.bits() | (1 << 25)),
        (TpmCc::Unseal, 1 << 25),
        (TpmCc::ContextLoad, TpmaCc::R_HANDLE.bits()),
        (TpmCc::ContextSave, 1 << 25),
        (TpmCc::FlushContext, 0),
        (TpmCc::LoadExternal, TpmaCc::R_HANDLE.bits()),
        (TpmCc::PolicyAuthorize, 1 << 25),
        (TpmCc::PolicyAuthValue, 1 << 25),
        (TpmCc::PolicyCommandCode, 1 << 25),
        (TpmCc::PolicyOr, 1 << 25),
        (TpmCc::ReadPublic, 1 << 25),
        (TpmCc::StartAuthSession, TpmaCc::R_HANDLE.bits() | (2 << 25)),
        (TpmCc::VerifySignature, 1 << 25),
        (TpmCc::GetCapability, 0),
        (TpmCc::GetRandom, 0),
        (TpmCc::PcrRead, 0),
        (TpmCc::PolicyPcr, 1 << 25),
        (TpmCc::PolicyRestart, 1 << 25),
        (TpmCc::PcrExtend, Self::PCR_WRITE),
        (TpmCc::PolicyGetDigest, 1 << 25),
        (TpmCc::PolicyPassword, 1 << 25),
    ];

    fn page<T: Copy, const N: usize>(
        request: &TpmGetCapabilityCommand,
        entries: impl Iterator<Item = (u32, T)>,
    ) -> Result<(TpmList<T, N>, bool), TpmRc> {
        let mut list = TpmList::new();
        let mut entries = entries.skip_while(|(key, _)| *key < request.property.value());
        for (_, value) in entries
            .by_ref()
            .take(request.property_count.value() as usize)
        {
            list.try_push(value).map_err(|_| Self::FAILURE)?;
        }
        Ok((list, entries.next().is_some()))
    }

    fn properties(&self) -> Result<impl Iterator<Item = (u32, TpmsTaggedProperty)>, TpmRc> {
        let frame = u32::try_from(TPM_MAX_COMMAND_SIZE).map_err(|_| Self::FAILURE)?;
        let buffer = u32::try_from(MAX_BUFFER_SIZE).map_err(|_| Self::FAILURE)?;
        let digest = u32::try_from(Self::MAX_DIGEST_SIZE).map_err(|_| Self::FAILURE)?;
        let count = u32::try_from(Self::COMMANDS.len()).map_err(|_| Self::FAILURE)?;
        let persistent = self.objects.persistent_count()?;
        let loaded = self.sessions.count()?;
        let properties = [
            (TpmPt::FamilyIndicator, u32::from_be_bytes(*b"2.0\0")),
            (TpmPt::Level, 0),
            (TpmPt::Manufacturer, u32::from_be_bytes(*b"SH  ")),
            (TpmPt::VendorString1, u32::from_be_bytes(*b"tpm2")),
            (TpmPt::VendorString2, u32::from_be_bytes(*b"sh\0\0")),
            (TpmPt::InputBuffer, buffer),
            (TpmPt::HrTransientMin, ObjectStore::TRANSIENT_LIMIT),
            (TpmPt::HrPersistentMin, ObjectStore::PERSISTENT_LIMIT),
            (TpmPt::HrLoadedMin, SessionStore::LIMIT),
            (TpmPt::ActiveSessionsMax, SessionStore::LIMIT),
            (TpmPt::PcrCount, PcrBank::COUNT),
            (TpmPt::PcrSelectMin, PcrBank::WIDTH),
            (TpmPt::ContextHash, u32::from(TpmAlgId::Sha256.value())),
            (TpmPt::ContextSym, u32::from(TpmAlgId::Aes.value())),
            (TpmPt::ContextSymSize, 128),
            (TpmPt::MaxCommandSize, frame),
            (TpmPt::MaxResponseSize, frame),
            (TpmPt::MaxDigest, digest),
            (TpmPt::MaxObjectContext, buffer),
            (TpmPt::TotalCommands, count),
            (TpmPt::LibraryCommands, count),
            (TpmPt::VendorCommands, 0),
            (TpmPt::MaxCapBuffer, buffer),
            (TpmPt::HrLoaded, loaded),
            (TpmPt::HrLoadedAvail, SessionStore::LIMIT - loaded),
            (TpmPt::HrActive, loaded),
            (TpmPt::HrActiveAvail, SessionStore::LIMIT - loaded),
            (TpmPt::HrTransientAvail, self.objects.transient_available()?),
            (TpmPt::HrPersistent, persistent),
            (
                TpmPt::HrPersistentAvail,
                ObjectStore::PERSISTENT_LIMIT - persistent,
            ),
        ];
        let entries = properties.into_iter().map(|(property, value)| {
            (
                property.value(),
                TpmsTaggedProperty {
                    property,
                    value: value.into(),
                },
            )
        });
        Ok(entries)
    }

    pub(super) fn capability(
        &self,
        request: &TpmGetCapabilityCommand,
    ) -> Result<TpmGetCapabilityResponse, TpmRc> {
        let (data, more) = match request.cap {
            TpmCap::Commands => {
                let entries = Self::COMMANDS.iter().map(|&(cc, flags)| {
                    (cc.value(), TpmaCc::from_bits_truncate(cc.value() | flags))
                });
                let (list, more) = Self::page(request, entries)?;
                (TpmuCapabilities::Commands(list), more)
            }
            TpmCap::TpmProperties => {
                let (list, more) = Self::page(request, self.properties()?)?;
                (TpmuCapabilities::TpmProperties(list), more)
            }
            TpmCap::Algs => {
                let signing = TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::SIGNING;
                let algorithms = [
                    (
                        TpmAlgId::Rsa,
                        TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::OBJECT,
                    ),
                    (TpmAlgId::Sha1, TpmaAlgorithm::HASH),
                    (TpmAlgId::Aes, TpmaAlgorithm::SYMMETRIC),
                    (
                        TpmAlgId::KeyedHash,
                        TpmaAlgorithm::HASH
                            | TpmaAlgorithm::OBJECT
                            | TpmaAlgorithm::SIGNING
                            | TpmaAlgorithm::ENCRYPTING,
                    ),
                    (TpmAlgId::Sha256, TpmaAlgorithm::HASH),
                    (TpmAlgId::Sha384, TpmaAlgorithm::HASH),
                    (TpmAlgId::Sha512, TpmaAlgorithm::HASH),
                    (TpmAlgId::Rsassa, signing),
                    (TpmAlgId::Rsapss, signing),
                    (TpmAlgId::Ecdsa, signing),
                    (
                        TpmAlgId::Ecc,
                        TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::OBJECT,
                    ),
                    (
                        TpmAlgId::Cfb,
                        TpmaAlgorithm::SYMMETRIC | TpmaAlgorithm::ENCRYPTING,
                    ),
                ];
                let entries = algorithms.into_iter().map(|(alg, alg_properties)| {
                    (
                        u32::from(alg.value()),
                        TpmsAlgProperty {
                            alg,
                            alg_properties,
                        },
                    )
                });
                let (list, more) = Self::page(request, entries)?;
                (TpmuCapabilities::Algs(list), more)
            }
            TpmCap::Handles
                if TpmHt::from_handle(request.property.value()) == Some(TpmHt::LOADED_SESSION) =>
            {
                let entries = self
                    .sessions
                    .handles()
                    .map(|(key, handle)| (key, handle.into()));
                let (list, more) = Self::page(request, entries)?;
                (TpmuCapabilities::Handles(list), more)
            }
            TpmCap::Handles => {
                let entries = (0..PcrBank::COUNT)
                    .chain(self.objects.handles(request.property.value()))
                    .map(|index| (index, index.into()));
                let (list, more) = Self::page(request, entries)?;
                (TpmuCapabilities::Handles(list), more)
            }
            TpmCap::Pcrs => {
                let mut banks = TpmList::new();
                banks
                    .try_push(PcrBank::selection()?)
                    .map_err(|_| Self::FAILURE)?;
                (TpmuCapabilities::Pcrs(banks), false)
            }
            TpmCap::EccCurves => {
                let curve = TpmEccCurve::NistP256;
                let (list, more) =
                    Self::page(request, std::iter::once((u32::from(curve.value()), curve)))?;
                (TpmuCapabilities::EccCurves(list), more)
            }
            TpmCap::PpCommands => (TpmuCapabilities::PpCommands(TpmList::new()), false),
            TpmCap::AuditCommands => (TpmuCapabilities::AuditCommands(TpmList::new()), false),
            _ => return Err(Self::VALUE),
        };
        Ok(TpmGetCapabilityResponse {
            handles: [],
            more_data: more.into(),
            capability_data: TpmsCapabilityData {
                capability: request.cap,
                data,
            },
        })
    }
}
