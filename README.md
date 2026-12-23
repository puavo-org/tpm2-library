# tpm2-library

```mermaid
flowchart TB
    sh["tpm2sh"] --> crypto["tpm2-crypto"]
    sh --> device["tpm2-device"]
    sh --> policy["tpm2-policy-language"]
    sh --> protocol["tpm2-protocol"]
    sh --> service["tpm2-service"]
    sh --> tpmkey["tpm2-tpmkey"]
    sh --> vtpm["tpm2-vtpm"]

    crypto --> protocol
    device --> crypto
    device --> protocol
    policy --> crypto
    policy --> protocol
    service -.-> device
    service --> protocol
    tpmkey --> protocol
    vtpm --> crypto
    vtpm --> protocol
```

Rust libraries for the Trusted Platform Module (TPM) 2.0 and [tpm2sh(1)],
a command-line utility for Linux, macOS and Windows.

[tpm2sh] covers installation and the first commands. The [remote attestation
example](crates/sh/examples/attestation) shows the client and verifier
exchange. [tpm2sh(1)] also describes policies, kernel trusted keys and the
internal software TPM for QEMU or the Linux vTPM proxy.

## Libraries

| Crate                  | Interface                                           |
| ---------------------- | --------------------------------------------------- |
| [tpm2-protocol]        | Borrowed wire views and fixed-capacity TPM types    |
| [tpm2-device]          | Transports, command execution, and sessions         |
| [tpm2-service]         | TPM command dispatch, locality, and host reset      |
| [tpm2-crypto]          | Names, hashes, HMACs, key derivation, and templates |
| [tpm2-policy-language] | Policy expressions, command lists, and digests      |
| [tpm2-tpmkey]          | PEM and DER encodings of ASN.1 TPMKey files         |
| [tpm2-vtpm]            | Virtual handles for saved object contexts           |

`tpm2-protocol` and the synchronous `tpm2-service` API need only `core`.
The `dispatcher` feature requires `alloc` and the host adapters require `std`.

## Build

Run `make` with Rust 1.95 or later, `pkg-config`, and the OpenSSL development
files. Build the library documentation with `cargo doc --workspace --no-deps`.

On Linux, build `tpm2sh` with AWS-LC instead of OpenSSL:

```sh
cargo build --locked -p tpm2sh --no-default-features --features aws-lc
```

Use `aws-lc-fips` for FIPS mode. Neither AWS-LC build supports SM2, SM3,
P-192 or Brainpool. FIPS mode does not certify the application.

## Release packages

From a clean checkout, `make package` builds Linux and Windows packages for
ARM64 and x64. On Apple Silicon it also builds the macOS ARM64 archive using
OpenSSL 3 from `OPENSSL_DIR` or Homebrew `openssl@3`. To build only that
archive, run `make package PLATFORMS=darwin-arm64`.

By default, `make publish` requires all five packages. To publish from
Linux, first copy the macOS archive and its `.sha256` and `.commit` files for
the same release commit into `target/artifacts/`.

## Contributing

Run `make ci` before submitting [pull requests][prs] against `main`.
Describe the problem, change, and test results. For device changes, include
the TPM model, kernel version, and any skipped checks.

Keep commits focused and sign off with `git commit -s`. Use the existing
seeded tests and doc tests instead of adding `#[test]` unit tests.

Send plain-text questions to [tpm-protocol@lists.linux.dev][list]. To
[subscribe] or [unsubscribe], send an empty message to the corresponding
address.

## License

The libraries use `MIT OR Apache-2.0`. `tpm2sh` uses `GPL-2.0-or-later`.

[tpm2-protocol]: crates/protocol
[tpm2-device]: crates/device
[tpm2-service]: crates/service
[tpm2-crypto]: crates/crypto
[tpm2-policy-language]: crates/policy-language
[tpm2-tpmkey]: crates/tpmkey
[tpm2-vtpm]: crates/vtpm
[tpm2sh]: crates/sh
[tpm2sh(1)]: man/man1/tpm2sh.1
[prs]: https://github.com/puavo-org/tpm2-library/pulls
[list]: mailto:tpm-protocol@lists.linux.dev
[subscribe]: mailto:tpm-protocol+subscribe@lists.linux.dev
[unsubscribe]: mailto:tpm-protocol+unsubscribe@lists.linux.dev
