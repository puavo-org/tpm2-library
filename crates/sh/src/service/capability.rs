// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{ObjectStore, PcrBank, Service, SessionStore};
use tpm2_protocol::{
    basic::TpmList,
    constant::{MAX_BUFFER_SIZE, MAX_NV_BUFFER_SIZE, TPM_MAX_COMMAND_SIZE},
    data::{
        TpmAlgId, TpmCap, TpmCc, TpmHt, TpmPt, TpmRc, TpmaCc, TpmsAlgProperty, TpmsCapabilityData,
        TpmsTaggedProperty, TpmuCapabilities,
    },
    frame::{TpmGetCapabilityCommand, TpmGetCapabilityResponse},
};

impl Service {
    pub(super) const COMMANDS: &[(TpmCc, TpmaCc, &[TpmCc])] = {
        use TpmCc as C;
        use TpmaCc as A;
        const PCR_WRITE: TpmaCc = A::NV.with_c_handles(1);
        const ONE_HANDLE: TpmaCc = A::empty().with_c_handles(1);
        const TWO_HANDLES: TpmaCc = A::empty().with_c_handles(2);
        const OBJECT_DEPS: &[TpmCc] = &[C::FlushContext, C::ReadPublic];
        const POLICY_DEPS: &[TpmCc] = &[C::StartAuthSession];
        &[
            (
                C::EvictControl,
                A::NV.with_c_handles(2),
                &[C::CreatePrimary],
            ),
            (C::CreatePrimary, A::R_HANDLE.with_c_handles(1), OBJECT_DEPS),
            (C::PcrEvent, PCR_WRITE, &[]),
            (C::PcrReset, PCR_WRITE, &[]),
            (C::SelfTest, A::NV, &[]),
            (C::Startup, A::NV, &[]),
            (C::Shutdown, A::NV, &[]),
            (
                C::ActivateCredential,
                TWO_HANDLES,
                &[C::Load, C::PolicySecret],
            ),
            (C::NvRead, TWO_HANDLES, &[C::NvReadPublic]),
            (C::PolicySecret, TWO_HANDLES, POLICY_DEPS),
            (C::Create, ONE_HANDLE, &[C::CreatePrimary]),
            (C::Load, A::R_HANDLE.with_c_handles(1), &[C::Create]),
            (C::Quote, ONE_HANDLE, &[C::Load]),
            (C::Unseal, ONE_HANDLE, &[C::Load]),
            (C::ContextLoad, A::R_HANDLE, &[C::ContextSave]),
            (C::ContextSave, ONE_HANDLE, &[C::ContextLoad]),
            (C::FlushContext, A::empty(), &[]),
            (C::LoadExternal, A::R_HANDLE, OBJECT_DEPS),
            (
                C::PolicyAuthorize,
                ONE_HANDLE,
                &[C::StartAuthSession, C::VerifySignature],
            ),
            (C::PolicyAuthValue, ONE_HANDLE, POLICY_DEPS),
            (C::PolicyCommandCode, ONE_HANDLE, POLICY_DEPS),
            (C::PolicyOr, ONE_HANDLE, POLICY_DEPS),
            (C::NvReadPublic, ONE_HANDLE, &[C::NvRead]),
            (C::ReadPublic, ONE_HANDLE, &[]),
            (
                C::StartAuthSession,
                A::R_HANDLE.with_c_handles(2),
                &[C::FlushContext],
            ),
            (C::VerifySignature, ONE_HANDLE, &[C::LoadExternal]),
            (C::GetCapability, A::empty(), &[]),
            (C::GetRandom, A::empty(), &[]),
            (C::PcrRead, A::empty(), &[]),
            (C::PolicyPcr, ONE_HANDLE, POLICY_DEPS),
            (C::PolicyRestart, ONE_HANDLE, POLICY_DEPS),
            (C::PcrExtend, PCR_WRITE, &[]),
            (C::PolicyGetDigest, ONE_HANDLE, POLICY_DEPS),
            (C::PolicyPassword, ONE_HANDLE, POLICY_DEPS),
        ]
    };

    fn page<T: Copy, const N: usize>(
        request: &TpmGetCapabilityCommand,
        entries: impl Iterator<Item = (u32, T)>,
    ) -> Result<(TpmList<T, N>, bool), TpmRc> {
        let mut list = TpmList::new();
        let mut entries = entries.skip_while(|(key, _)| *key < request.property.value());
        let count = (request.property_count.value() as usize).min(N);
        for (_, value) in entries.by_ref().take(count) {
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
        let identity = &self.profile.properties;
        let spec = &identity.specification;
        let platform = &identity.platform_specification;
        let properties = [
            (TpmPt::FamilyIndicator, u32::from_be_bytes(*b"2.0\0")),
            (TpmPt::Level, spec.level),
            (TpmPt::Revision, spec.revision),
            (TpmPt::DayOfYear, spec.day),
            (TpmPt::Year, spec.year),
            (TpmPt::Manufacturer, identity.manufacturer),
            (TpmPt::VendorString1, identity.vendor[0]),
            (TpmPt::VendorString2, identity.vendor[1]),
            (TpmPt::VendorString3, identity.vendor[2]),
            (TpmPt::VendorString4, identity.vendor[3]),
            (TpmPt::FirmwareVersion1, identity.firmware[0]),
            (TpmPt::FirmwareVersion2, identity.firmware[1]),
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
            (TpmPt::PsFamilyIndicator, identity.platform_family),
            (TpmPt::PsLevel, platform.level),
            (TpmPt::PsRevision, platform.revision),
            (TpmPt::PsDayOfYear, platform.day),
            (TpmPt::PsYear, platform.year),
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
                let entries = self.profile.commands.iter().map(|(&cc, &attributes)| {
                    let code = cc.value();
                    (code, TpmaCc::from_bits_truncate(code) | attributes)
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
                let start = request.property.value();
                let entries = (start..PcrBank::COUNT)
                    .chain(self.objects.handles(start))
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
                    .curve()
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
