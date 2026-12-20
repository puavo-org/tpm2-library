// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, ObjectStore, PcrBank, SessionStore};
use tpm2_protocol::{
    basic::TpmList,
    constant::{MAX_BUFFER_SIZE, MAX_NV_BUFFER_SIZE, TPM_MAX_COMMAND_SIZE},
    data::{
        TpmAlgId, TpmCap, TpmCc, TpmHt, TpmPt, TpmRc, TpmaCc, TpmsAlgProperty, TpmsCapabilityData,
        TpmsTaggedProperty, TpmuCapabilities,
    },
    frame::{TpmGetCapabilityCommand, TpmGetCapabilityResponse},
};

impl Emulator {
    const PCR_WRITE: u32 = TpmaCc::NV.bits() | (1 << 25);
    pub(super) const COMMANDS: &[(TpmCc, u32)] = &[
        (TpmCc::EvictControl, TpmaCc::NV.bits() | (2 << 25)),
        (TpmCc::CreatePrimary, TpmaCc::R_HANDLE.bits() | (1 << 25)),
        (TpmCc::PcrEvent, Self::PCR_WRITE),
        (TpmCc::PcrReset, Self::PCR_WRITE),
        (TpmCc::SelfTest, TpmaCc::NV.bits()),
        (TpmCc::Startup, TpmaCc::NV.bits()),
        (TpmCc::Shutdown, TpmaCc::NV.bits()),
        (TpmCc::ActivateCredential, 2 << 25),
        (TpmCc::NvRead, 2 << 25),
        (TpmCc::PolicySecret, 2 << 25),
        (TpmCc::Create, 1 << 25),
        (TpmCc::Load, TpmaCc::R_HANDLE.bits() | (1 << 25)),
        (TpmCc::Quote, 1 << 25),
        (TpmCc::Unseal, 1 << 25),
        (TpmCc::ContextLoad, TpmaCc::R_HANDLE.bits()),
        (TpmCc::ContextSave, 1 << 25),
        (TpmCc::FlushContext, 0),
        (TpmCc::LoadExternal, TpmaCc::R_HANDLE.bits()),
        (TpmCc::PolicyAuthorize, 1 << 25),
        (TpmCc::PolicyAuthValue, 1 << 25),
        (TpmCc::PolicyCommandCode, 1 << 25),
        (TpmCc::PolicyOr, 1 << 25),
        (TpmCc::NvReadPublic, 1 << 25),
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
        let digest = u32::try_from(self.profile.max_digest).map_err(|_| Self::FAILURE)?;
        let count = u32::try_from(self.profile.commands.len()).map_err(|_| Self::FAILURE)?;
        let persistent = self.objects.persistent_count()?;
        let loaded = self.sessions.count()?;
        let properties = [
            (TpmPt::FamilyIndicator, u32::from_be_bytes(*b"2.0\0")),
            (TpmPt::Level, 0),
            (TpmPt::Manufacturer, self.profile.manufacturer),
            (TpmPt::VendorString1, self.profile.vendor[0]),
            (TpmPt::VendorString2, self.profile.vendor[1]),
            (TpmPt::VendorString3, self.profile.vendor[2]),
            (TpmPt::VendorString4, self.profile.vendor[3]),
            (TpmPt::FirmwareVersion1, self.profile.firmware[0]),
            (TpmPt::FirmwareVersion2, self.profile.firmware[1]),
            (TpmPt::InputBuffer, buffer),
            (TpmPt::HrTransientMin, ObjectStore::TRANSIENT_LIMIT),
            (TpmPt::HrPersistentMin, ObjectStore::PERSISTENT_LIMIT),
            (TpmPt::HrLoadedMin, SessionStore::LIMIT),
            (TpmPt::ActiveSessionsMax, SessionStore::LIMIT),
            (TpmPt::PcrCount, PcrBank::COUNT),
            (TpmPt::PcrSelectMin, PcrBank::WIDTH),
            (TpmPt::NvIndexMax, u32::from(ObjectStore::NV_INDEX_MAX)),
            (TpmPt::ContextHash, u32::from(TpmAlgId::Sha256.value())),
            (TpmPt::ContextSym, u32::from(TpmAlgId::Aes.value())),
            (TpmPt::ContextSymSize, 128),
            (TpmPt::MaxCommandSize, frame),
            (TpmPt::MaxResponseSize, frame),
            (TpmPt::MaxDigest, digest),
            (
                TpmPt::MaxObjectContext,
                u32::try_from(ObjectStore::MAX_CONTEXT).map_err(|_| Self::FAILURE)?,
            ),
            (TpmPt::TotalCommands, count),
            (TpmPt::LibraryCommands, count),
            (TpmPt::VendorCommands, 0),
            (
                TpmPt::NvBufferMax,
                u32::try_from(MAX_NV_BUFFER_SIZE).map_err(|_| Self::FAILURE)?,
            ),
            (TpmPt::MaxCapBuffer, buffer),
            (TpmPt::HrNvIndex, self.objects.nv_count()?),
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
        let nv = self.profile.commands.contains_key(&TpmCc::NvRead);
        let entries = properties
            .into_iter()
            .filter(move |(property, _)| {
                nv || !matches!(
                    property,
                    TpmPt::NvIndexMax | TpmPt::NvBufferMax | TpmPt::HrNvIndex
                )
            })
            .map(|(property, value)| {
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
                let entries = self.profile.commands.iter().map(|(&cc, &flags)| {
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
                let entries = self
                    .profile
                    .algorithms
                    .iter()
                    .map(|(&alg, &alg_properties)| {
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
                let entries = self
                    .profile
                    .curve
                    .into_iter()
                    .map(|curve| (u32::from(curve.value()), curve));
                let (list, more) = Self::page(request, entries)?;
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
