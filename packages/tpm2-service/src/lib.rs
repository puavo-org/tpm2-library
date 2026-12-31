// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Serve TPM 2.0 commands independently of the host transport.
//!
//! [`TpmService`] tracks locality and reset state. Your implementation of
//! [`TpmEngine`] owns the TPM state, checks authorization and decodes command
//! parameters. The host and engine provide their own storage.
//!
//! # Synchronous execution
//!
//! [`TpmService::dispatch`] takes a complete command and a separate reply
//! buffer of at least `TPM_MAX_COMMAND_SIZE` bytes. It checks the command
//! envelope before calling the engine. The engine must check the authorization
//! entries and typed parameters. Send only the returned reply slice, then wipe
//! both buffers.
//!
//! ```
//! use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
//! use tpm2_service::{TpmEngine, TpmService, TpmServiceError};
//! use zeroize::Zeroizing;
//!
//! fn serve_one<E: TpmEngine>(
//!     service: &TpmService,
//!     engine: &mut E,
//!     frame: &[u8],
//!     send: impl FnOnce(&[u8]),
//! ) -> Result<(), TpmServiceError<E::Error>> {
//!     let mut response = Zeroizing::new([0; TPM_MAX_COMMAND_SIZE]);
//!     send(service.dispatch(engine, frame, &mut response[..])?);
//!     Ok(())
//! }
//! ```
//!
//! An invalid envelope, such as an unknown command code, produces a TPM error
//! reply. [`TpmOutcome::Rejected`] discards partial engine output and encodes
//! a non-success status. For [`TpmOutcome::Written`], the service checks the
//! reply structure against the request's command code. A malformed reply or
//! host failure returns [`TpmServiceError`]: there is no reply to send.
//!
//! Locality starts at zero. [`TpmService::stop`] blocks execution until
//! [`TpmService::reset`] succeeds and restores locality zero. The engine
//! chooses whether to cold start or resume saved state.
//!
//! # Buffered execution
//!
//! [`TpmDispatcher`] accepts one operation at a time and stores the command
//! and reply inline. Both execution models work without `std` or an async
//! runtime. The caller schedules all engine and transport work. An event loop
//! can return on a would-block result and poll again when ready.
//!
//! ```
//! use tpm2_service::{Action, TpmDispatcher, TpmDispatcherError, TpmOutcome};
//!
//! # fn main() -> Result<(), TpmDispatcherError> {
//! let mut dispatcher = TpmDispatcher::new();
//! // TPM2_SelfTest with fullTest clear.
//! dispatcher.submit_command(&[0x80, 1, 0, 0, 0, 11, 0, 0, 1, 0x43, 0])?;
//! let mut output = [0; 10];
//! let mut written = 0;
//! loop {
//!     match dispatcher.poll() {
//!         Action::Execute { id, response, .. } => {
//!             // Stand in for an engine that reports success.
//!             response[..10].copy_from_slice(&[0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0]);
//!             dispatcher.submit_outcome(id, TpmOutcome::Written(10))?;
//!         }
//!         Action::WriteReply { id, bytes } => {
//!             // The transport accepts at most four bytes at a time.
//!             let n = bytes.len().min(4);
//!             output[written..written + n].copy_from_slice(&bytes[..n]);
//!             written += n;
//!             dispatcher.reply_written(id, n)?;
//!         }
//!         Action::Idle => break,
//!         Action::Reset { .. } => unreachable!("no reset requested"),
//!     }
//! }
//! assert_eq!(output, [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0]);
//! # Ok(())
//! # }
//! ```
//!
//! Polling repeats the pending action. Execute it once and report progress
//! with its original operation ID. A short write leaves the unwritten bytes
//! pending. With the `alloc` feature (or its alias `dispatcher`), you can
//! instead copy a complete, unread reply into a `Vec<u8>` with `take_reply`.
//!
//! If the engine or transport fails, abort the pending operation and drain or
//! cancel external work before reuse. Discard the connection after a failed
//! partial write. Aborting cannot undo engine effects. A failed or aborted
//! reset leaves execution stopped.
//!
//! # Host interfaces
//!
//! The host adapters require `std` and are enabled by Cargo features:
//!
//! - `in-process` connects an engine directly to `tpm2_device::TpmDevice`.
//! - `vtpm-proxy` serves Linux TPM proxy devices created via `/dev/vtpmx` or
//!   adopted through a [server descriptor].
//! - `qemu` serves guests on Linux and macOS over a [control channel] and a
//!   command socket. Migration is unsupported.
//!
//! Other hosts must keep command and reply storage separate, bound untrusted
//! input, and protect saved engine state against tampering and rollback. A TPM
//! quote alone does not attest an enclave or trust domain.
//!
//! [server descriptor]: https://docs.kernel.org/security/tpm/tpm_vtpm_proxy.html
//! [control channel]: https://www.qemu.org/docs/master/specs/tpm.html

#![no_std]
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod dispatcher;
#[cfg(any(
    all(feature = "qemu", any(target_os = "linux", target_os = "macos")),
    all(target_os = "linux", feature = "vtpm-proxy")
))]
mod host;
#[cfg(feature = "in-process")]
pub mod in_process;
mod reply;
mod service;

pub use dispatcher::{Action, OperationId, TpmDispatcher, TpmDispatcherError};
#[cfg(all(feature = "qemu", any(target_os = "linux", target_os = "macos")))]
pub use host::qemu;
#[cfg(all(target_os = "linux", feature = "vtpm-proxy"))]
pub use host::vtpm_proxy;
pub use reply::TpmOutcome;
pub use service::{TpmEngine, TpmLocality, TpmReset, TpmService, TpmServiceError};
