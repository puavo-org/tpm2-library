// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Send and receive TPM 2.0 commands over a [`TpmTransport`].
//!
//! On Linux, open `/dev/tpmrm0` with `TpmPosixDevice`, which requires read and
//! write access to the device. On Windows, open a TPM Base Services (TBS)
//! context with `TpmTbsDevice`. [`TpmDeviceError::MissingDevice`] then means
//! that TBS or a TPM 2.0 is unavailable, and Windows policy may block
//! individual commands.
//!
//! ```no_run
//! use tpm2_device::{TpmDevice, TpmDeviceError};
//!
//! fn main() -> Result<(), TpmDeviceError> {
//!     #[cfg(unix)]
//!     let transport = tpm2_device::TpmPosixDevice::builder()
//!         .with_path("/dev/tpmrm0")
//!         .build()?;
//!     #[cfg(windows)]
//!     let transport = tpm2_device::TpmTbsDevice::open()?;
//!
//!     let mut device = TpmDevice::new(Box::new(transport));
//!     for property in device.fetch_algorithm_properties()? {
//!         println!("{property:?}");
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # Send a command
//!
//! [`TpmDevice::transmit`] borrows its reply from the device. Unmarshal the
//! fields to retain before sending another command. Trace logs contain only
//! command names and lengths.
//!
//! Authorize a command with [`TpmPassword`] or [`TpmPolicySession`] through
//! [`TpmDevice::transmit_authorized`], or with [`TpmHmacSession`] and
//! [`TpmHmacAuth`] through [`TpmDevice::transmit_authorized_with`].
//! [`TpmDevice::transmit_with_policy`] authorizes a second handle with a policy
//! session. Supply trusted object and NV index Names in handle order and repeat
//! a Name for a repeated handle. The device derives PCR, hierarchy and session
//! Names from their handles. A verified response advances the session nonce.
//! Release a session with [`TpmSession::flush`].
//!
//! # Read random bytes
//!
//! Use [`TpmDevice::get_random`] with or without a bound session.
//!
//! # Serve a client
//!
//! [`TpmStreamTransport`] frames a blocking byte stream in either direction. On
//! the server side, [`TpmResponder::recv_command`] borrows a command from the
//! responder's buffer and [`TpmResponder::send_response`] returns the reply.
//! The `tpm2-service` crate validates commands and drives the TPM engine.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

mod hmac;
mod host;
mod random;
mod transport;

pub use hmac::TpmHmacAuth;
#[cfg(unix)]
pub use host::posix::transport::{TpmPosixDevice, TpmPosixDeviceBuilder};
#[cfg(windows)]
pub use host::windows::transport::TpmTbsDevice;
pub use transport::{TpmStreamTransport, TpmTransport, read_frame, read_frame_or_eof, write_frame};

use log::{debug, trace};
use openssl::{error::ErrorStack, rand::rand_bytes};
use std::{cell::RefCell, marker::PhantomData, mem::MaybeUninit, rc::Rc};

use tpm2_crypto::{TpmCryptoError, TpmHash};
use tpm2_protocol::{
    TpmError, TpmUnmarshal, TpmWriter,
    basic::{TpmHandle, TpmUint32},
    constant::{MAX_DIGEST_SIZE, MAX_HANDLES, TPM_MAX_COMMAND_SIZE},
    data::{
        Tpm2bAuth, Tpm2bEncryptedSecret, Tpm2bName, Tpm2bNonce, TpmAlgId, TpmCap, TpmCc,
        TpmEccCurve, TpmHt, TpmPt, TpmRc, TpmRcBase, TpmRh, TpmSe, TpmSt, TpmaSession,
        TpmsAlgProperty, TpmsAuthCommand, TpmsAuthResponse, TpmsCapabilityData, TpmsContext,
        TpmsPcrSelect, TpmsPcrSelection, TpmtPublic, TpmtSymDefObject, TpmuCapabilities,
    },
    frame::{
        TpmAuthCommands, TpmCommandValue as TpmCommand, TpmContextLoadCommand,
        TpmContextLoadResponse, TpmContextSaveCommand, TpmContextSaveResponse,
        TpmFlushContextCommand, TpmFrame, TpmGetCapabilityCommand, TpmGetCapabilityResponse,
        TpmReadPublicCommand, TpmReadPublicResponse, TpmResponse, TpmStartAuthSessionCommand,
        TpmStartAuthSessionResponse, TpmUnmarshalBody, tpm_marshal_command,
    },
};
use zeroize::{Zeroize, Zeroizing};

/// Errors that can occur when talking to a TPM device.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TpmDeviceError {
    /// The TPM device is already mutably borrowed.
    #[error("device already borrowed")]
    AlreadyBorrowed,

    /// A cryptographic operation failed.
    #[error("crypto")]
    Crypto(#[from] TpmCryptoError),

    /// The operation was interrupted by the caller.
    #[error("interrupted")]
    Interrupted,

    /// The TPM returned a missing, extra or inconsistent authorization.
    #[error("invalid response authorization for {0}")]
    InvalidAuthorization(TpmCc),

    /// An invalid command code was used.
    #[error("invalid command code: {0}")]
    InvalidCc(TpmCc),

    /// A TPM frame header declares an out-of-range size.
    #[error("invalid frame size: {0}")]
    InvalidFrameSize(usize),

    /// Command handles and the supplied object Names do not match.
    #[error("invalid or missing object Names for {0}")]
    InvalidNames(TpmCc),

    /// `TPM2_GetRandom` returned no bytes or more bytes than requested.
    #[error("invalid random response: requested {requested} bytes, received {received}")]
    InvalidRandomSize {
        /// The number of bytes requested.
        requested: usize,
        /// The number of bytes in the response.
        received: usize,
    },

    /// The requested hierarchy cannot bind a random response session.
    #[error("invalid random session hierarchy: {0:?}")]
    InvalidRandomBinding(TpmRh),

    /// Bound or salted HMAC sessions need additional key material.
    #[error("HMAC authorization requires an unbound, unsalted session")]
    UnsupportedHmacSession,

    /// An I/O error occurred when accessing the TPM device.
    #[error("I/O")]
    Io(#[from] std::io::Error),

    /// Marshaling a TPM protocol encoded object failed.
    #[error("marshal")]
    Marshal(#[source] TpmError),

    /// The requested capability is not available from the TPM.
    #[error("missing capability: {0}")]
    MissingCapability(TpmCap),

    /// No TPM device is available.
    #[error("missing device")]
    MissingDevice,

    /// No PCR banks are available on the TPM.
    #[error("missing PCR banks")]
    MissingPcrBanks,

    /// A libcrypto operation failed.
    #[error("openssl")]
    Openssl(#[from] ErrorStack),

    /// The PCR selection masks differ between active banks.
    #[error("PCR bank selection mismatch")]
    PcrBankSelectionMismatch,

    /// The TPM response did not match the expected command code.
    #[error("response mismatch: {0}")]
    ResponseMismatch(TpmCc),

    /// The TPM command timed out.
    #[error("timeout")]
    Timeout,

    /// The TPM returned an error code.
    #[error("{0}")]
    TpmRc(TpmRc),

    /// Unmarshaling a TPM protocol encoded object failed.
    #[error("unmarshal")]
    Unmarshal(#[source] TpmError),
}

impl From<TpmRc> for TpmDeviceError {
    fn from(rc: TpmRc) -> Self {
        Self::TpmRc(rc)
    }
}

/// Calls `function` with an exclusive borrow of the shared [`TpmDevice`].
///
/// # Errors
///
/// Returns [`TpmDeviceError::MissingDevice`] if `device` is `None` or
/// [`TpmDeviceError::AlreadyBorrowed`] if the device is already borrowed.
/// Propagates errors returned by `function`.
pub fn with_device<F, T, E>(device: Option<&Rc<RefCell<TpmDevice>>>, function: F) -> Result<T, E>
where
    F: FnOnce(&mut TpmDevice) -> Result<T, E>,
    E: From<TpmDeviceError>,
{
    let device_rc = device.ok_or(TpmDeviceError::MissingDevice)?;
    let mut device_guard = device_rc
        .try_borrow_mut()
        .map_err(|_| TpmDeviceError::AlreadyBorrowed)?;
    function(&mut device_guard)
}

/// A TPM that executes commands over a [`TpmTransport`].
///
/// The device owns one frame buffer. It wipes each command after
/// transmission and each response on reuse or drop.
pub struct TpmDevice {
    transport: Box<dyn TpmTransport>,
    frame: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for TpmDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmDevice").finish_non_exhaustive()
    }
}

// A password session carries the plaintext password in the HMAC field.
struct PreparedAuth<const N: usize>([TpmsAuthCommand; N]);

impl<const N: usize> Drop for PreparedAuth<N> {
    fn drop(&mut self) {
        for auth in &mut self.0 {
            auth.hmac.as_mut().zeroize();
        }
    }
}

impl TpmDevice {
    const NO_SESSIONS: &'static [TpmsAuthCommand] = &[];

    /// Number of items requested per paginated `GetCapability` query.
    #[allow(clippy::cast_possible_truncation)]
    const CAPABILITY_PAGE_SIZE: TpmUint32 = TpmUint32::new(MAX_HANDLES as u32);

    /// Creates a `TpmDevice` driving the given transport.
    #[must_use]
    pub fn new(transport: Box<dyn TpmTransport>) -> Self {
        Self {
            transport,
            frame: Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)),
        }
    }

    /// Sends a command and borrows its response from the device buffer.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::Marshal`] if the command cannot be encoded,
    /// [`TpmDeviceError::Unmarshal`] if the response is malformed, or
    /// [`TpmDeviceError::TpmRc`] if the TPM rejects the command.
    /// Returns [`TpmDeviceError::InvalidAuthorization`] if a successful
    /// reply's session tag or authorization count differs from the request.
    /// Propagates transport errors, including timeouts and interruptions.
    pub fn transmit<C: TpmFrame>(
        &mut self,
        command: &C,
        sessions: &[TpmsAuthCommand],
    ) -> Result<&TpmResponse, TpmDeviceError> {
        self.exchange(command, sessions, |_| Ok(()))
    }

    fn transmit_no_sessions<R: TpmUnmarshalBody>(
        &mut self,
        command: &impl TpmFrame,
    ) -> Result<R, TpmDeviceError> {
        self.transmit(command, Self::NO_SESSIONS)?
            .unmarshal::<R>()
            .map_err(TpmDeviceError::Unmarshal)
    }

    /// Transmits a command with one authorization and checks its response.
    ///
    /// # Errors
    /// Returns an error if preparation, transmission or response validation fails.
    pub fn transmit_authorized<C: TpmFrame>(
        &mut self,
        command: &C,
        authorization: &mut impl TpmAuthorization,
    ) -> Result<&TpmResponse, TpmDeviceError> {
        self.transmit_authorized_with(command, authorization, &())
    }

    /// Authorizes a command using borrowed, command-specific inputs.
    ///
    /// # Errors
    /// Returns an error if preparation, transmission or response verification fails.
    pub fn transmit_authorized_with<C: TpmFrame, A>(
        &mut self,
        command: &C,
        authorization: &mut impl TpmAuthorization<A>,
        input: &A,
    ) -> Result<&TpmResponse, TpmDeviceError> {
        let prepared = PreparedAuth([authorization
            .prepare(command, input)
            .inspect_err(|_| self.frame.zeroize())?]);
        let sessions = &prepared.0;
        self.exchange(command, sessions, |response| {
            let reply = TpmAuthorizationResponse::new(command.cc(), response, &sessions[0].nonce)?;
            authorization.finish(&reply, input)
        })
    }

    /// Authorizes two handles, with a policy session for the second handle.
    ///
    /// # Errors
    /// Returns an error if either authorization, the exchange or response verification fails.
    pub fn transmit_with_policy<C: TpmFrame, A>(
        &mut self,
        command: &C,
        first: &mut impl TpmAuthorization<A>,
        input: &A,
        policy: &mut TpmPolicySession,
    ) -> Result<&TpmResponse, TpmDeviceError> {
        let mut prepared = PreparedAuth([
            first
                .prepare(command, input)
                .inspect_err(|_| self.frame.zeroize())?,
            TpmsAuthCommand::default(),
        ]);
        prepared.0[1] = policy
            .prepare(command, &())
            .inspect_err(|_| self.frame.zeroize())?;
        let sessions = &prepared.0;
        self.exchange(command, sessions, |response| {
            let cc = command.cc();
            let (parameters, area) = response
                .parameters_and_auth(cc)
                .map_err(TpmDeviceError::Unmarshal)?;
            let (auth, area) =
                TpmsAuthResponse::unmarshal(area).map_err(TpmDeviceError::Unmarshal)?;
            let (second, rest) =
                TpmsAuthResponse::unmarshal(area).map_err(TpmDeviceError::Unmarshal)?;
            if !rest.is_empty() {
                return Err(TpmDeviceError::InvalidAuthorization(cc));
            }
            first.finish(
                &TpmAuthorizationResponse {
                    cc,
                    parameters,
                    nonce_caller: &sessions[0].nonce,
                    auth,
                },
                input,
            )?;
            policy.finish(
                &TpmAuthorizationResponse {
                    cc,
                    parameters,
                    nonce_caller: &sessions[1].nonce,
                    auth: second,
                },
                &(),
            )
        })
    }

    fn exchange<C: TpmFrame>(
        &mut self,
        command: &C,
        sessions: &[TpmsAuthCommand],
        verify: impl FnOnce(&TpmResponse) -> Result<(), TpmDeviceError>,
    ) -> Result<&TpmResponse, TpmDeviceError> {
        // Own the zeroizing buffer locally so it is wiped even on unwind.
        let mut frame = std::mem::take(&mut self.frame);
        frame.as_mut_slice().zeroize();
        let result = (|| {
            let cc = command.cc();
            let tag = if sessions.is_empty() {
                TpmSt::NoSessions
            } else {
                TpmSt::Sessions
            };
            frame.resize(TPM_MAX_COMMAND_SIZE, 0);
            let mut writer = TpmWriter::new(&mut frame);
            tpm_marshal_command(command, tag, sessions, &mut writer)
                .map_err(TpmDeviceError::Marshal)?;
            trace!("{cc} command: {} bytes", writer.len());
            self.transport.send(writer.as_bytes())?;
            frame.zeroize();

            self.transport.recv(&mut frame)?;
            trace!("{cc} response: {} bytes", frame.len());
            let response = TpmResponse::cast(&frame).map_err(TpmDeviceError::Unmarshal)?;
            let rc = response.rc().map_err(TpmDeviceError::Unmarshal)?;
            if rc != TpmRc::Fmt0(TpmRcBase::Success) {
                return Err(TpmDeviceError::TpmRc(rc));
            }
            let count = response
                .session_count(cc)
                .map_err(TpmDeviceError::Unmarshal)?;
            if response.tag().map_err(TpmDeviceError::Unmarshal)? != tag || count != sessions.len()
            {
                return Err(TpmDeviceError::InvalidAuthorization(cc));
            }
            verify(response)
        })();
        if result.is_err() {
            frame.zeroize();
        }
        self.frame = frame;
        result?;
        TpmResponse::cast(&self.frame).map_err(TpmDeviceError::Unmarshal)
    }

    /// Collects capability entries across all pages returned by the TPM.
    ///
    /// # Errors
    ///
    /// Propagates errors from fetching or decoding a page.
    fn get_capability<T: Copy>(
        &mut self,
        cap: TpmCap,
        property_start: u32,
        extract: impl Fn(&TpmuCapabilities) -> Result<&[T], TpmDeviceError>,
        next_prop: impl Fn(&T) -> u32,
    ) -> Result<Vec<T>, TpmDeviceError> {
        let mut results = Vec::new();
        self.visit_capability(cap, property_start, extract, next_prop, |page| {
            results.extend_from_slice(page);
            Ok(())
        })?;
        Ok(results)
    }

    fn visit_capability<T>(
        &mut self,
        cap: TpmCap,
        property_start: u32,
        extract: impl Fn(&TpmuCapabilities) -> Result<&[T], TpmDeviceError>,
        next_prop: impl Fn(&T) -> u32,
        mut visit: impl FnMut(&[T]) -> Result<(), TpmDeviceError>,
    ) -> Result<(), TpmDeviceError> {
        let mut prop = property_start;
        loop {
            let (more_data, cap_data) =
                self.get_capability_page(cap, TpmUint32::from(prop), Self::CAPABILITY_PAGE_SIZE)?;
            let items = extract(&cap_data.data)?;
            visit(items)?;

            if !more_data {
                break;
            }

            let last = items.last().ok_or(TpmDeviceError::MissingCapability(cap))?;
            let next = next_prop(last);
            if next <= prop {
                return Err(TpmDeviceError::MissingCapability(cap));
            }
            prop = next;
        }
        Ok(())
    }

    /// Retrieves all algorithm properties supported by the TPM.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::MissingCapability`] if the TPM does not
    /// return algorithm properties. Propagates command and decoding errors.
    pub fn fetch_algorithm_properties(&mut self) -> Result<Vec<TpmsAlgProperty>, TpmDeviceError> {
        self.get_capability(
            TpmCap::Algs,
            0,
            |caps| match caps {
                TpmuCapabilities::Algs(algs) => Ok(algs),
                _ => Err(TpmDeviceError::MissingCapability(TpmCap::Algs)),
            },
            |last| u32::from(last.alg.value()) + 1,
        )
    }

    /// Retrieves all handles of a specific type from the TPM.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::MissingCapability`] if the TPM does not
    /// return a handle list. Propagates command and decoding errors.
    pub fn fetch_handles(&mut self, class: TpmHt) -> Result<Vec<TpmHandle>, TpmDeviceError> {
        let first = class.first_handle();
        let mut handles = self.get_capability(
            TpmCap::Handles,
            first,
            |caps| match caps {
                TpmuCapabilities::Handles(handles) => Ok(handles),
                _ => Err(TpmDeviceError::MissingCapability(TpmCap::Handles)),
            },
            |last| (first | (last.value() & 0x00ff_ffff)).saturating_add(1),
        )?;
        if class == TpmHt::Persistent {
            if handles
                .iter()
                .any(|handle| TpmHt::from_handle(handle.value()) != Some(class))
                || !handles.is_sorted_by(|a, b| a.value() < b.value())
            {
                return Err(TpmDeviceError::MissingCapability(TpmCap::Handles));
            }
        } else {
            // Loaded sessions have either session type, and the reference
            // implementation reports all saved sessions as HMAC sessions.
            let is_session = |kind| matches!(kind, TpmHt::HmacSession | TpmHt::PolicySession);
            handles.retain(|handle| {
                TpmHt::from_handle(handle.value())
                    .is_some_and(|kind| kind == class || (is_session(kind) && is_session(class)))
            });
        }
        Ok(handles)
    }

    /// Retrieves all available ECC curves supported by the TPM.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::MissingCapability`] if the TPM does not
    /// return a curve list. Propagates command and decoding errors.
    pub fn fetch_ecc_curves(&mut self) -> Result<Vec<TpmEccCurve>, TpmDeviceError> {
        self.get_capability(
            TpmCap::EccCurves,
            0,
            |caps| match caps {
                TpmuCapabilities::EccCurves(curves) => Ok(curves),
                _ => Err(TpmDeviceError::MissingCapability(TpmCap::EccCurves)),
            },
            |last| u32::from(last.value()) + 1,
        )
    }

    /// Retrieves the list of active PCR banks and the bank selection mask.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::MissingCapability`] for an unexpected
    /// capability, [`TpmDeviceError::MissingPcrBanks`] if no bank is active,
    /// or [`TpmDeviceError::PcrBankSelectionMismatch`] if the active banks
    /// have different selection masks. Propagates command and decoding errors.
    pub fn fetch_pcr_bank_list(
        &mut self,
    ) -> Result<(Vec<TpmAlgId>, TpmsPcrSelect), TpmDeviceError> {
        let mut common_select = None;
        let mut algs = Vec::new();
        self.visit_capability::<TpmsPcrSelection>(
            TpmCap::Pcrs,
            0,
            |caps| match caps {
                TpmuCapabilities::Pcrs(pcrs) => Ok(pcrs),
                _ => Err(TpmDeviceError::MissingCapability(TpmCap::Pcrs)),
            },
            |last| u32::from(last.hash.value()) + 1,
            |page| {
                for &TpmsPcrSelection { hash, pcr_select } in page {
                    if pcr_select.iter().all(|&byte| byte == 0) {
                        debug!(
                            "skipping unallocated bank {hash:?} (mask: {})",
                            hex::encode(&*pcr_select)
                        );
                        continue;
                    }
                    if *common_select.get_or_insert(pcr_select) != pcr_select {
                        return Err(TpmDeviceError::PcrBankSelectionMismatch);
                    }
                    algs.push(hash);
                }
                Ok(())
            },
        )?;

        let select = common_select.ok_or(TpmDeviceError::MissingPcrBanks)?;

        algs.sort_unstable();
        Ok((algs, select))
    }

    /// Reads one page of capability data.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::transmit`] and response decoding.
    fn get_capability_page(
        &mut self,
        cap: TpmCap,
        property: TpmUint32,
        property_count: TpmUint32,
    ) -> Result<(bool, TpmsCapabilityData), TpmDeviceError> {
        let cmd = TpmGetCapabilityCommand {
            cap,
            property,
            property_count,
            handles: [],
        };

        let body = self.transmit_no_sessions::<TpmGetCapabilityResponse>(&cmd)?;

        Ok((body.more_data.into(), body.capability_data))
    }

    /// Reads a specific TPM property.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::MissingCapability`] if the TPM does not
    /// return the property. Propagates command and decoding errors.
    pub fn fetch_tpm_property(&mut self, property: TpmPt) -> Result<u32, TpmDeviceError> {
        let (_, cap_data) = self.get_capability_page(
            TpmCap::TpmProperties,
            TpmUint32::from(property.value()),
            TpmUint32::from(1),
        )?;

        let TpmuCapabilities::TpmProperties(props) = &cap_data.data else {
            return Err(TpmDeviceError::MissingCapability(TpmCap::TpmProperties));
        };

        let Some(prop) = props.iter().find(|prop| prop.property == property) else {
            return Err(TpmDeviceError::MissingCapability(TpmCap::TpmProperties));
        };

        Ok(prop.value.value())
    }

    /// Reads the TPM's remaining dictionary-attack attempts in one capability query.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::MissingCapability`] if either property is absent.
    /// Propagates command and decoding errors.
    pub fn remaining_auth_tries(&mut self) -> Result<u32, TpmDeviceError> {
        let (_, cap_data) = self.get_capability_page(
            TpmCap::TpmProperties,
            TpmPt::LockoutCounter.value().into(),
            2u32.into(),
        )?;
        let missing = TpmDeviceError::MissingCapability(TpmCap::TpmProperties);
        let TpmuCapabilities::TpmProperties(props) = &cap_data.data else {
            return Err(missing);
        };
        let mut props = props.iter();
        match (props.next(), props.next()) {
            (Some(failures), Some(max))
                if failures.property == TpmPt::LockoutCounter
                    && max.property == TpmPt::MaxAuthFail =>
            {
                Ok(max.value.value().saturating_sub(failures.value.value()))
            }
            _ => Err(missing),
        }
    }

    /// Reads the public area of a TPM object.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::transmit`] and response decoding.
    pub fn read_public(
        &mut self,
        handle: TpmHandle,
    ) -> Result<(TpmtPublic, Tpm2bName), TpmDeviceError> {
        let cmd = TpmReadPublicCommand { handles: [handle] };
        let body = self.transmit_no_sessions::<TpmReadPublicResponse>(&cmd)?;

        Ok((body.out_public.inner, body.name))
    }

    /// Returns the first persistent handle with the requested Name, or `None`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::fetch_handles`] and [`Self::read_public`],
    /// except for handles that disappear during the search.
    pub fn find_persistent(
        &mut self,
        target_name: &Tpm2bName,
    ) -> Result<Option<TpmHandle>, TpmDeviceError> {
        for handle in self.fetch_handles(TpmHt::Persistent)? {
            match self.read_public(handle) {
                Ok((_, name)) => {
                    if name == *target_name {
                        return Ok(Some(handle));
                    }
                }
                Err(TpmDeviceError::TpmRc(rc)) => {
                    let base = rc.base();
                    if base == TpmRcBase::ReferenceH0 || base == TpmRcBase::Handle {
                        continue;
                    }
                    return Err(TpmDeviceError::TpmRc(rc));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    /// Saves the context of a transient object or session.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::transmit`] and response decoding.
    pub fn save_context(&mut self, save_handle: TpmHandle) -> Result<TpmsContext, TpmDeviceError> {
        let cmd = TpmContextSaveCommand {
            handles: [save_handle],
        };
        let body = self.transmit_no_sessions::<TpmContextSaveResponse>(&cmd)?;

        Ok(body.context)
    }

    /// Loads a TPM context and returns the handle.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::transmit`] and response decoding.
    pub fn load_context(&mut self, context: TpmsContext) -> Result<TpmHandle, TpmDeviceError> {
        let mut cmd = TpmContextLoadCommand {
            context,
            handles: [],
        };
        let response = self.transmit(&cmd, Self::NO_SESSIONS);
        cmd.context.context_blob.as_mut().zeroize();
        let body = response?
            .unmarshal::<TpmContextLoadResponse>()
            .map_err(TpmDeviceError::Unmarshal)?;
        let [handle] = body.handles;

        Ok(handle)
    }

    /// Flushes a transient object or session from the TPM.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::transmit`].
    pub fn flush_context(&mut self, handle: TpmHandle) -> Result<(), TpmDeviceError> {
        let cmd = TpmFlushContextCommand {
            flush_handle: handle,
            handles: [],
        };
        self.transmit(&cmd, Self::NO_SESSIONS)?;
        Ok(())
    }

    /// Loads a session context and then flushes the resulting handle.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::load_context`] and [`Self::flush_context`].
    /// A missing handle during loading counts as success.
    pub fn flush_session(&mut self, context: TpmsContext) -> Result<(), TpmDeviceError> {
        match self.load_context(context) {
            Ok(handle) => self.flush_context(handle),
            Err(TpmDeviceError::TpmRc(rc)) => {
                let base = rc.base();
                if base == TpmRcBase::ReferenceH0 || base == TpmRcBase::Handle {
                    Ok(())
                } else {
                    Err(TpmDeviceError::TpmRc(rc))
                }
            }
            Err(e) => Err(e),
        }
    }
}

/// Receive TPM commands and send replies over a [`TpmTransport`].
///
/// Unlike [`TpmDevice`], the responder reads a command first. It handles
/// framing only. A command service can pass the bytes borrowed
/// from [`Self::recv_command`] to its handler and return a complete frame
/// with [`Self::send_response`].
pub struct TpmResponder {
    transport: Box<dyn TpmTransport>,
    command: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for TpmResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmResponder").finish_non_exhaustive()
    }
}

impl TpmResponder {
    /// Creates a `TpmResponder` serving over the given transport.
    #[must_use]
    pub fn new(transport: Box<dyn TpmTransport>) -> Self {
        Self {
            transport,
            command: Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)),
        }
    }

    /// Receives a command and borrows its bytes from the responder buffer.
    ///
    /// # Errors
    ///
    /// Returns [`Io`](crate::TpmDeviceError::Io) with
    /// [`UnexpectedEof`](std::io::ErrorKind::UnexpectedEof) when the peer
    /// disconnects. Propagates other transport errors.
    pub fn recv_command(&mut self) -> Result<&[u8], TpmDeviceError> {
        self.command.as_mut_slice().zeroize();
        self.transport
            .recv(&mut self.command)
            .inspect_err(|_| self.command.zeroize())?;
        Ok(&self.command)
    }

    /// Sends a marshaled response frame.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`TpmTransport::send`].
    pub fn send_response(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError> {
        self.command.zeroize();
        self.transport.send(frame)
    }

    /// Serves commands until the peer disconnects.
    ///
    /// `handler` must return a complete response for every command, including
    /// TPM errors. If the handler can fail without a reply, use
    /// [`Self::recv_command`] and [`Self::send_response`] separately.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`TpmTransport::recv_or_eof`] and
    /// [`TpmTransport::send`]. With [`TpmStreamTransport`], a truncated frame
    /// returns [`UnexpectedEof`](std::io::ErrorKind::UnexpectedEof).
    pub fn serve<H>(&mut self, mut handler: H) -> Result<(), TpmDeviceError>
    where
        H: FnMut(&[u8]) -> Vec<u8>,
    {
        // Own the zeroizing buffer locally so it is wiped even on unwind.
        let mut command = std::mem::take(&mut self.command);
        command.as_mut_slice().zeroize();
        let result = (|| {
            while let Some(frame) = self.transport.recv_or_eof(&mut command)? {
                let response = Zeroizing::new(handler(frame));
                command.zeroize();
                self.transport.send(&response)?;
            }
            Ok(())
        })();
        command.zeroize();
        self.command = command;
        result
    }
}

/// A successful command's response and the caller nonce used to authorize it.
#[non_exhaustive]
pub struct TpmAuthorizationResponse<'a> {
    /// Original command code.
    pub cc: TpmCc,
    /// Wire parameters without handles, size field or authorization area.
    pub parameters: &'a [u8],
    /// Nonce sent with this command.
    pub nonce_caller: &'a Tpm2bNonce,
    /// Response authorization for this session.
    pub auth: TpmsAuthResponse,
}

impl<'a> TpmAuthorizationResponse<'a> {
    fn new(
        cc: TpmCc,
        response: &'a TpmResponse,
        nonce_caller: &'a Tpm2bNonce,
    ) -> Result<Self, TpmDeviceError> {
        let (parameters, area) = response
            .parameters_and_auth(cc)
            .map_err(TpmDeviceError::Unmarshal)?;
        if area.is_empty() {
            return Err(TpmDeviceError::InvalidAuthorization(cc));
        }
        let (auth, rest) = TpmsAuthResponse::unmarshal(area).map_err(TpmDeviceError::Unmarshal)?;
        if !rest.is_empty() {
            return Err(TpmDeviceError::InvalidAuthorization(cc));
        }
        Ok(Self {
            cc,
            parameters,
            nonce_caller,
            auth,
        })
    }

    fn check_session(&self, session: &impl TpmSession) -> Result<(), TpmDeviceError> {
        if self.auth.nonce.is_empty()
            || self.auth.nonce.len() != session.nonce_tpm().len()
            || self.auth.session_attributes != session.attributes()
        {
            return Err(TpmDeviceError::InvalidAuthorization(self.cc));
        }
        Ok(())
    }
}

/// Prepares a command authorization and processes its successful response.
pub trait TpmAuthorization<A = ()> {
    /// Builds the authorization for this command.
    ///
    /// # Errors
    /// Returns an error if the authorization cannot be constructed.
    fn prepare(
        &mut self,
        command: &impl TpmFrame,
        input: &A,
    ) -> Result<TpmsAuthCommand, TpmDeviceError>;

    /// Checks the response before updating session state.
    ///
    /// # Errors
    /// Returns an error if the authorization does not match the command.
    fn finish(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        input: &A,
    ) -> Result<(), TpmDeviceError>;
}

/// A borrowed password for `TPM_RS_PW` authorization.
pub struct TpmPassword<'a>(pub &'a [u8]);

impl TpmAuthorization for TpmPassword<'_> {
    fn prepare(&mut self, _: &impl TpmFrame, (): &()) -> Result<TpmsAuthCommand, TpmDeviceError> {
        Ok(TpmsAuthCommand {
            session_handle: TpmRh::Pw.value().into(),
            hmac: Tpm2bAuth::try_from(self.0).map_err(TpmDeviceError::Marshal)?,
            ..Default::default()
        })
    }

    fn finish(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        (): &(),
    ) -> Result<(), TpmDeviceError> {
        let auth = &response.auth;
        if !auth.nonce.is_empty()
            || !auth.hmac.is_empty()
            || auth.session_attributes != TpmaSession::CONTINUE_SESSION
        {
            return Err(TpmDeviceError::InvalidAuthorization(response.cc));
        }
        Ok(())
    }
}

/// Builder for a policy or trial session.
pub type TpmPolicySessionBuilder = TpmSessionBuilder<TpmPolicySession>;

/// Builder for an HMAC session.
pub type TpmHmacSessionBuilder = TpmSessionBuilder<TpmHmacSession>;

/// Parameters shared by TPM sessions.
pub struct TpmSessionBuilder<S> {
    bind: TpmHandle,
    tpm_key: TpmHandle,
    nonce_caller: Option<Tpm2bNonce>,
    encrypted_salt: Tpm2bEncryptedSecret,
    session: PhantomData<fn() -> S>,
    symmetric: TpmtSymDefObject,
    auth_hash: TpmAlgId,
}

impl<S> Default for TpmSessionBuilder<S> {
    fn default() -> Self {
        Self {
            bind: TpmRh::Null.value().into(),
            tpm_key: TpmRh::Null.value().into(),
            nonce_caller: None,
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session: PhantomData,
            symmetric: TpmtSymDefObject::default(),
            auth_hash: TpmAlgId::Sha256,
        }
    }
}

impl<S> TpmSessionBuilder<S> {
    /// Creates a builder for an unbound, unsalted session using SHA-256.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the entity to bind. Ordinary HMAC authorization requires no binding.
    #[must_use]
    pub fn with_bind(mut self, bind: TpmHandle) -> Self {
        self.bind = bind;
        self
    }

    /// Sets the handle of the TPM key used to decrypt the salt.
    #[must_use]
    pub fn with_tpm_key(mut self, tpm_key: TpmHandle) -> Self {
        self.tpm_key = tpm_key;
        self
    }

    /// Supplies the caller nonce instead of generating one when opening the session.
    #[must_use]
    pub fn with_nonce_caller(mut self, nonce: Tpm2bNonce) -> Self {
        self.nonce_caller = Some(nonce);
        self
    }

    /// Supplies an encrypted salt. HMAC sessions must be unsalted.
    #[must_use]
    pub fn with_encrypted_salt(mut self, salt: Tpm2bEncryptedSecret) -> Self {
        self.encrypted_salt = salt;
        self
    }

    /// Sets the symmetric parameters sent to `TPM2_StartAuthSession`.
    #[must_use]
    pub fn with_symmetric(mut self, symmetric: TpmtSymDefObject) -> Self {
        self.symmetric = symmetric;
        self
    }

    /// Sets the session hash algorithm.
    #[must_use]
    pub fn with_auth_hash(mut self, auth_hash: TpmAlgId) -> Self {
        self.auth_hash = auth_hash;
        self
    }

    fn start(
        self,
        device: &mut TpmDevice,
        session_type: TpmSe,
    ) -> Result<TpmSessionState, TpmDeviceError> {
        let nonce_caller = if let Some(nonce) = self.nonce_caller {
            nonce
        } else {
            TpmSessionState::generate_nonce(self.auth_hash)?
        };

        let cmd = TpmStartAuthSessionCommand {
            nonce_caller,
            encrypted_salt: self.encrypted_salt,
            session_type,
            symmetric: self.symmetric,
            auth_hash: self.auth_hash,
            handles: [self.tpm_key, self.bind],
        };

        let body = device.transmit_no_sessions::<TpmStartAuthSessionResponse>(&cmd)?;
        let [handle] = body.handles;
        let nonce_tpm = body.nonce_tpm;

        Ok(TpmSessionState {
            handle,
            attributes: TpmaSession::CONTINUE_SESSION,
            hash_alg: self.auth_hash,
            nonce_tpm,
        })
    }
}

impl TpmPolicySessionBuilder {
    /// Opens a policy session.
    ///
    /// # Errors
    /// Returns an error if nonce generation or `TPM2_StartAuthSession` fails.
    pub fn open(self, device: &mut TpmDevice) -> Result<TpmPolicySession, TpmDeviceError> {
        self.start(device, TpmSe::Policy).map(TpmPolicySession)
    }

    /// Opens a trial session for computing a policy digest without authorization.
    ///
    /// # Errors
    /// Returns an error if nonce generation or `TPM2_StartAuthSession` fails.
    pub fn open_trial(self, device: &mut TpmDevice) -> Result<TpmTrialSession, TpmDeviceError> {
        self.start(device, TpmSe::Trial).map(TpmTrialSession)
    }
}

impl TpmHmacSessionBuilder {
    /// Opens an unbound, unsalted HMAC session for use with [`TpmHmacAuth`].
    ///
    /// # Errors
    /// Returns an error for binding or salt inputs, or if session creation fails.
    pub fn open(self, device: &mut TpmDevice) -> Result<TpmHmacSession, TpmDeviceError> {
        if self.bind.value() != TpmRh::Null.value()
            || self.tpm_key.value() != TpmRh::Null.value()
            || !self.encrypted_salt.is_empty()
        {
            return Err(TpmDeviceError::UnsupportedHmacSession);
        }
        self.start(device, TpmSe::Hmac).map(TpmHmacSession)
    }
}

/// Shared state of an active TPM session.
#[derive(Debug)]
pub struct TpmSessionState {
    handle: TpmHandle,
    attributes: TpmaSession,
    hash_alg: TpmAlgId,
    nonce_tpm: Tpm2bNonce,
}

impl TpmSessionState {
    fn generate_nonce(hash_alg: TpmAlgId) -> Result<Tpm2bNonce, TpmDeviceError> {
        let size = TpmHash::try_from(hash_alg)?.size();
        let mut bytes = [0; MAX_DIGEST_SIZE];
        rand_bytes(&mut bytes[..size])?;
        Tpm2bNonce::try_from(&bytes[..size]).map_err(TpmDeviceError::Marshal)
    }
}

/// Operations shared by TPM sessions.
pub trait TpmSession {
    /// Borrows the session state without transferring ownership of the handle.
    fn state(&self) -> &TpmSessionState;

    /// Returns the session handle.
    #[must_use]
    fn handle(&self) -> TpmHandle {
        self.state().handle
    }

    /// Returns the session attributes.
    #[must_use]
    fn attributes(&self) -> TpmaSession {
        self.state().attributes
    }

    /// Returns the hash algorithm used by the session.
    #[must_use]
    fn hash_alg(&self) -> TpmAlgId {
        self.state().hash_alg
    }

    /// Returns the nonce generated by the TPM.
    #[must_use]
    fn nonce_tpm(&self) -> &Tpm2bNonce {
        &self.state().nonce_tpm
    }

    /// Flushes the session context from the TPM.
    ///
    /// # Errors
    /// Returns an error if `TPM2_FlushContext` fails.
    fn flush(&self, device: &mut TpmDevice) -> Result<(), TpmDeviceError> {
        device.flush_context(self.handle())
    }
}

/// An active HMAC session.
#[derive(Debug)]
#[must_use = "flush the session when it is no longer needed"]
pub struct TpmHmacSession(TpmSessionState);

impl TpmSession for TpmHmacSession {
    fn state(&self) -> &TpmSessionState {
        &self.0
    }
}

impl TpmHmacSession {
    /// Creates a builder for an HMAC authorization session.
    #[must_use]
    pub fn builder() -> TpmHmacSessionBuilder {
        TpmHmacSessionBuilder::new()
    }
}

/// An active policy session.
#[derive(Debug)]
#[must_use = "flush the session when it is no longer needed"]
pub struct TpmPolicySession(TpmSessionState);

impl TpmSession for TpmPolicySession {
    fn state(&self) -> &TpmSessionState {
        &self.0
    }
}

impl TpmAuthorization for TpmPolicySession {
    fn prepare(&mut self, _: &impl TpmFrame, (): &()) -> Result<TpmsAuthCommand, TpmDeviceError> {
        Ok(TpmsAuthCommand {
            session_handle: self.handle(),
            nonce: TpmSessionState::generate_nonce(self.hash_alg())?,
            session_attributes: self.attributes(),
            hmac: Tpm2bAuth::default(),
        })
    }

    fn finish(
        &mut self,
        response: &TpmAuthorizationResponse<'_>,
        (): &(),
    ) -> Result<(), TpmDeviceError> {
        response.check_session(self)?;
        if !response.auth.hmac.is_empty() {
            return Err(TpmDeviceError::InvalidAuthorization(response.cc));
        }
        self.0.nonce_tpm = response.auth.nonce;
        Ok(())
    }
}

impl TpmPolicySession {
    /// Creates a builder for a policy or trial session.
    #[must_use]
    pub fn builder() -> TpmPolicySessionBuilder {
        TpmPolicySessionBuilder::new()
    }

    /// Applies a list of policy commands to this session.
    ///
    /// Sets the session handle before sending each command. Scrubs each yielded
    /// authorization list when its command finishes or fails. Unyielded items
    /// and copies retained by the caller are unaffected.
    ///
    /// # Errors
    ///
    /// Returns [`TpmDeviceError::InvalidCc`] for an unsupported command.
    /// Propagates errors from [`TpmDevice::transmit`] and response validation.
    pub fn run(
        &self,
        device: &mut TpmDevice,
        commands: impl IntoIterator<Item = (TpmCommand, TpmAuthCommands)>,
    ) -> Result<(), TpmDeviceError> {
        self.0.run_policy(device, commands)
    }
}

/// An active trial session for computing policy digests.
///
/// Open with [`TpmPolicySessionBuilder::open_trial`]. A trial session cannot
/// authorize a command through the device's typed authorization API.
#[derive(Debug)]
#[must_use = "flush the session when it is no longer needed"]
pub struct TpmTrialSession(TpmSessionState);

impl TpmSession for TpmTrialSession {
    fn state(&self) -> &TpmSessionState {
        &self.0
    }
}

impl TpmTrialSession {
    /// Applies policy commands as in [`TpmPolicySession::run`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`TpmPolicySession::run`].
    pub fn run(
        &self,
        device: &mut TpmDevice,
        commands: impl IntoIterator<Item = (TpmCommand, TpmAuthCommands)>,
    ) -> Result<(), TpmDeviceError> {
        self.0.run_policy(device, commands)
    }
}

impl TpmSessionState {
    fn run_policy(
        &self,
        device: &mut TpmDevice,
        commands: impl IntoIterator<Item = (TpmCommand, TpmAuthCommands)>,
    ) -> Result<(), TpmDeviceError> {
        for (mut command_body, auth_sessions) in commands {
            // TpmAuthCommands only exposes an immutable slice. Scrub its
            // backing storage via MaybeUninit after the last borrow.
            let auth_sessions = Zeroizing::new(MaybeUninit::new(auth_sessions));
            // SAFETY: The guard contains the initialized list until drop.
            let sessions: &[TpmsAuthCommand] = unsafe { auth_sessions.assume_init_ref() };
            // The session handle follows zero, one, or two entity handles.
            let session_handle = self.handle;
            match &mut command_body {
                TpmCommand::PolicyPcr(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyOr(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyRestart(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyAuthorize(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyAuthValue(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyCommandCode(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyCounterTimer(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyCpHash(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyLocality(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyNameHash(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyTicket(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyPhysicalPresence(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyDuplicationSelect(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyGetDigest(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyPassword(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyNvWritten(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyTemplate(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyCapability(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyParameters(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicyTransportSpdm(cmd) => cmd.handles[0] = session_handle,
                TpmCommand::PolicySecret(cmd) => cmd.handles[1] = session_handle,
                TpmCommand::PolicySigned(cmd) => cmd.handles[1] = session_handle,
                TpmCommand::PolicyNv(cmd) => cmd.handles[2] = session_handle,
                TpmCommand::PolicyAuthorizeNv(cmd) => cmd.handles[2] = session_handle,
                TpmCommand::PolicyAcSendSelect(cmd) => cmd.handles[0] = session_handle,
                _ => {
                    return Err(TpmDeviceError::InvalidCc(command_body.cc()));
                }
            }
            let response = device.transmit(&command_body, sessions)?;
            if let [auth] = sessions
                && auth.session_handle.value() == TpmRh::Pw.value()
            {
                let reply =
                    TpmAuthorizationResponse::new(command_body.cc(), response, &auth.nonce)?;
                TpmPassword(auth.hmac.as_ref()).finish(&reply, &())?;
            }
        }
        Ok(())
    }
}
