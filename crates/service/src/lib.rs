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
//! All three adapters require `std`. The `in-process` adapter connects an
//! engine to `tpm2_device::TpmDevice` at locality zero. The `qemu` and
//! `vtpm-proxy` adapters also require Linux.
//!
//! - **Windows virtual driver:** Keep the [WDF request] alive through dispatch.
//!   `METHOD_BUFFERED` uses one system buffer for both directions. Use separate
//!   driver-owned reply storage and check the output limit before copying the
//!   reply. Do not retry a command to recover from a short output buffer.
//! - **Hyper-V guest:** [Enable-VMTPM] enables the built-in virtual TPM. It
//!   does not register a custom engine. A VMM implementing a TPM command
//!   response buffer (CRB) device must handle guest memory, registers and VM
//!   lifecycle. Copy commands out of guest memory before dispatch. Drain work
//!   before saving engine state with the VM.
//! - **Linux vTPM proxy:** `vtpm_proxy::VtpmProxy` creates a TPM 2.0 device
//!   through `/dev/vtpmx` or takes ownership of a [server descriptor]. It
//!   handles `TPM2_CC_SET_LOCALITY` before dispatch and writes each reply in
//!   one transaction. The kernel starts probing the new TPM immediately.
//! - **QEMU:** `qemu::Qemu` receives a data socket over the [control channel].
//!   Control messages select locality, stop or reset the service. The data
//!   socket carries TPM commands and replies. The adapter does not implement
//!   VM state migration.
//! - **Confidential computing:** For an engine in an SGX enclave or a TDX
//!   guest, treat host buffers and shared pages as untrusted. Bound the input
//!   length and copy the command into private memory once. Validate and execute
//!   that copy. Keep engine state and reply storage private and release only
//!   the intended reply. The trusted endpoint must authenticate control
//!   requests and protect saved state against disclosure, modification and
//!   rollback. A TPM quote alone does not attest the enclave or trust domain.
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
#[cfg(feature = "in-process")]
pub mod in_process;
#[cfg(all(target_os = "linux", any(feature = "qemu", feature = "vtpm-proxy")))]
mod linux;
#[cfg(all(target_os = "linux", feature = "qemu"))]
pub mod qemu;
mod reply;
mod service;
#[cfg(all(target_os = "linux", feature = "vtpm-proxy"))]
pub mod vtpm_proxy;

#[cfg(feature = "dispatcher")]
pub use dispatcher::{Action, OperationId, TpmDispatcher, TpmDispatcherError};
pub use reply::TpmOutcome;
pub use service::{TpmEngine, TpmLocality, TpmReset, TpmService, TpmServiceError};
