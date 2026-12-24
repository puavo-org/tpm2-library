# tpm2-service

`TpmService` and `TpmDispatcher` validate TPM 2.0 commands and replies without
`std`, an allocator or an async runtime. See the [API documentation and
runnable examples](https://docs.rs/tpm2-service).

Enable `alloc` for `TpmDispatcher::take_reply` (an owned `Vec`); `dispatcher`
is a compatibility alias for `alloc`. The `in-process`, `qemu` and `vtpm-proxy`
host adapters require `std`.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
