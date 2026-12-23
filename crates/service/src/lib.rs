// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Serve TPM 2.0 commands independently of the host transport.
//!
//! [`TpmService`] tracks locality and reset state and requires only `core`.
//! [`TpmEngine`] owns the TPM state, checks authorization and decodes command
//! parameters. The host and engine provide their own storage.
//!
//! # Synchronous execution
//!
//! [`TpmService::dispatch`] borrows separate command and reply buffers. It
//! validates the command envelope before calling the engine and checks the
//! reply before returning it. The caller wipes both buffers after use.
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
//! Invalid tags, unknown command codes and malformed lengths produce TPM error
//! replies. [`TpmOutcome::Rejected`] discards partial engine output and encodes
//! the supplied TPM status. [`TpmServiceError`] means there is no reply to send.
//!
//! Locality starts at zero. [`TpmService::stop`] blocks execution until
//! [`TpmService::reset`] succeeds and restores locality zero. The engine
//! chooses whether to cold start or resume saved state.
//!
//! # Buffered execution
//!
//! [`TpmDispatcher`] accepts one operation at a time and stores the command
//! and reply inline. Like [`TpmService`], it needs only `core`. The caller
//! schedules all work, including any waits for an engine or transport. An
//! event loop can return on a would-block result and poll again when ready.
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
//! pending. On failure, abort the operation and drain or cancel external work
//! before reuse. If a write partially succeeded, discard the connection.
//! Aborting cannot undo engine effects. A failed or aborted reset leaves
//! execution stopped.
//!
//! # Host interfaces
//!
//! The adapters require `std`. `in-process` connects an engine to
//! `tpm2_device::TpmDevice` at locality zero. The other adapters are:
//!
//! - On Linux, `vtpm_proxy::VtpmProxy` creates a device via `/dev/vtpmx` or
//!   adopts a [server descriptor]. The kernel probes the device immediately.
//!   The adapter handles `TPM2_CC_SET_LOCALITY` and writes each reply in one
//!   transaction.
//! - On Linux and macOS, `qemu::Qemu` receives a data socket over the
//!   [control channel], which handles locality, stop and reset requests.
//!   Migration is unsupported.
//!
//! For other hosts, keep command and reply storage separate:
//!
//! - **Windows:** Keep the [WDF request] alive through dispatch. With
//!   `METHOD_BUFFERED`, check the output limit before copying the reply back
//!   to the shared buffer. Never retry a command to fit a short buffer.
//! - **Hyper-V:** [Enable-VMTPM] selects the built-in TPM, not a custom engine.
//!   For a custom CRB device, copy commands out of guest memory before dispatch
//!   and drain pending work before saving VM and engine state.
//! - **SGX and TDX:** Bound the command length and copy untrusted input once.
//!   Validate and execute the private copy. Expose only the completed reply.
//!   Authenticate control requests and protect saved state against disclosure,
//!   tampering and rollback. A TPM quote alone does not attest the enclave or
//!   trust domain.
//!
//! [WDF request]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfrequest/nf-wdfrequest-wdfrequestretrieveinputbuffer
//! [Enable-VMTPM]: https://learn.microsoft.com/en-us/powershell/module/hyper-v/enable-vmtpm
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
