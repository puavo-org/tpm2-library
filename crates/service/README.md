# tpm2-service

`tpm2-service` validates TPM 2.0 commands and replies. Both APIs work without
`std`, an allocator or an async runtime:

- `TpmService::dispatch` borrows the caller's command and reply buffers.
- `TpmDispatcher` stores two 4096-byte buffers inline. Submit a complete
  command, poll for work, then report execution and write progress. The host
  decides when to wait for I/O and can use a blocking or async transport.

The `alloc` feature adds `TpmDispatcher::take_reply` for copying a reply to a
`Vec`. The previous `dispatcher` feature enables `alloc` for compatibility.
The `in-process`, `qemu` and `vtpm-proxy` host adapters require `std`.

[API documentation](https://docs.rs/tpm2-service)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
