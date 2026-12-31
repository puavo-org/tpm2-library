# tpm2_cli

`tpm2_cli` is the Rust library shared by `tpm2sh` and `tpm2cd`. It does not
install a command. Use it for argument parsing, device selection and secret
input. For a program that already has a transport, start with
[`tpm2-device`](https://docs.rs/tpm2-device) instead.

## Open the selected TPM

Use `Device` as an `argh` option with `Device::default()` for an omitted
option. `Device::specified` reports an explicit selection, not whether a
platform default exists. Call `check_backend()` before opening the device.

- On Unix, `device.open("MY_APP_DEVICE")` tries the explicit path, then the
  nonempty value of `MY_APP_DEVICE`, then `/dev/tpmrm0` on Linux. It selects
  one path; an open failure does not trigger a retry on another device.
- On Windows, `device.open()` connects to the selected local named pipe or
  opens TPM Base Services if the option was omitted.

`parse_cli` handles help and parse errors by exiting the process. After
parsing, use `report_error` to print a failure and return an exit code:
2 for `UsageError`, 1 for other errors. For a long-running command, install
`TEARDOWN` once and check `TEARDOWN.requested()` between operations.

## Read a secret

Pass `read_secret` a `SecretCommand` to run a helper, or `None` to read
redirected stdin or prompt on a terminal. Only terminal input supports
confirmation. A helper must exit successfully and write one line to stdout;
its failure does not select another input source. Keep the secret itself out
of the helper's arguments. The byte limit applies after optional hex decoding.

## Features

The default `openssl` feature also exposes `openpgp::Certificate` for
matching OpenPGP subkeys to card slots. To use `aws-lc` or `aws-lc-fips`,
disable default features and select one backend across the dependency graph.
Neither AWS-LC feature includes the `openpgp` module.

[API documentation](https://docs.rs/tpm2_cli)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
