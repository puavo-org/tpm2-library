# tpm2-service

`tpm2-service` connects a TPM 2.0 engine to a host. Implement `TpmEngine` to
own the TPM state, decode parameters, check authorization and execute commands.
The service checks command envelopes and reply structure. It does not
implement the TPM commands for you.

## Choose an execution model

- **Synchronous:** call `TpmService::dispatch` with a complete command and a
  separate reply buffer of at least `TPM_MAX_COMMAND_SIZE` bytes. Send only
  the returned slice. A TPM rejection is a reply; `TpmServiceError` means
  there is no reply to send.
- **Buffered:** call `TpmDispatcher::submit_command` and then `poll`. For
  `Action::Execute`, run the engine once and call `submit_outcome`. For
  `Action::WriteReply`, pass the number of bytes accepted to `reply_written`.
  Use the action's operation ID each time. Polling repeats unfinished work;
  it does not run the engine or advance a write.

Both APIs work without default features, `std` or an async runtime. Neither
allocates frame buffers on the heap. Enable `alloc` to copy a complete,
unread reply into your `Vec<u8>` with `TpmDispatcher::take_reply`.
`dispatcher` is a compatibility alias for `alloc`.

## Connect a host

The optional adapters require `std`:

- `in-process`: wrap the engine in `in_process::InProcess` and pass it as a
  transport to [`TpmDevice`](https://docs.rs/tpm2-device).
- `qemu` (Linux and macOS): implement `TpmReset` and use `qemu::Qemu::serve`
  with a Unix socket path for one guest. Migration is unsupported.
- `vtpm-proxy` (Linux): create a proxy through `/dev/vtpmx` with
  `vtpm_proxy::VtpmProxy::create`, or adopt a server descriptor with
  `from_fd`. Prepare the engine before the kernel starts probing the device.

`in-process` and `qemu` pull in `tpm2-device`. Keep the default `openssl`
feature or disable defaults and select `aws-lc` or `aws-lc-fips` consistently
with the other TPM crates. The standalone service does not need a backend.

[API documentation and examples](https://docs.rs/tpm2-service)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
