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
//! use std::error::Error;
//! use tpm2_device::TpmResponder;
//! use tpm2_service::{TpmEngine, TpmService};
//! use zeroize::Zeroize;
//!
//! fn serve_one<E: TpmEngine>(
//!     client: &mut TpmResponder,
//!     service: &TpmService,
//!     engine: &mut E,
//!     response: &mut [u8],
//! ) -> Result<(), Box<dyn Error + Send + Sync>>
//! where
//!     E::Error: Error + Send + Sync + 'static,
//! {
//!     let reply = service.dispatch(engine, client.recv_command()?, response)?;
//!     let result = client.send_response(reply);
//!     response.zeroize();
//!     result.map_err(Into::into)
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
//! The `dispatcher` feature requires `alloc`. `TpmDispatcher` owns two
//! `TPM_MAX_COMMAND_SIZE` buffers and accepts one operation at a time. Use it
//! when the host schedules execution and reply delivery separately.
//!
//! ```
//! # #[cfg(feature = "dispatcher")]
//! # mod buffered {
//! use std::io;
//! use tpm2_protocol::frame::TpmCommand;
//! use tpm2_service::{Action, TpmDispatcher, TpmLocality, TpmOutcome};
//!
//! async fn serve_one(
//!     dispatcher: &mut TpmDispatcher,
//!     frame: &[u8],
//!     mut execute: impl AsyncFnMut(
//!         TpmLocality, &TpmCommand, &mut [u8],
//!     ) -> io::Result<TpmOutcome>,
//!     mut write: impl AsyncFnMut(&[u8]) -> io::Result<usize>,
//! ) -> Result<(), Box<dyn std::error::Error>> {
//!     dispatcher.submit_command(frame)?;
//!     loop {
//!         match dispatcher.poll() {
//!             Action::Execute { id, locality, command, response } => {
//!                 let outcome = execute(locality, command, response).await?;
//!                 dispatcher.submit_outcome(id, outcome)?;
//!             }
//!             Action::WriteReply { id, bytes } => {
//!                 let n = write(bytes).await?;
//!                 if n == 0 {
//!                     return Err(io::Error::from(io::ErrorKind::WriteZero).into());
//!                 }
//!                 dispatcher.reply_written(id, n)?;
//!             }
//!             Action::Idle => return Ok(()),
//!             Action::Reset { .. } => return Err("unexpected host reset".into()),
//!         }
//!     }
//! }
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

#[cfg(any(feature = "dispatcher", feature = "in-process"))]
extern crate alloc;

#[cfg(any(feature = "dispatcher", feature = "in-process"))]
mod buffer;
#[cfg(feature = "dispatcher")]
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

#[cfg(feature = "dispatcher")]
pub use dispatcher::{Action, OperationId, TpmDispatcher, TpmDispatcherError};
#[cfg(all(feature = "qemu", any(target_os = "linux", target_os = "macos")))]
pub use host::qemu;
#[cfg(all(target_os = "linux", feature = "vtpm-proxy"))]
pub use host::vtpm_proxy;
pub use reply::TpmOutcome;
pub use service::{TpmEngine, TpmLocality, TpmReset, TpmService, TpmServiceError};
