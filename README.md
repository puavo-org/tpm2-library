# TPM 2.0 library crates

Rust libraries for the Trusted Platform Module (TPM) 2.0, [tpm2sh(1)] and
[tpm2cd], a virtual OpenPGP card for Linux, macOS and Windows.

```mermaid
flowchart TB
    sh("tpm2sh<br/>Command line")
    cd("tpm2cd<br/>OpenPGP card")
    app["tpm2_cli<br/>Application support"]
    device["tpm2-device<br/>Commands and sessions"]
    service["tpm2-service<br/>Backend dispatch"]
    policy["tpm2-policy-language<br/>Policy compiler"]
    vtpm["tpm2-vtpm<br/>Saved object contexts"]
    tpmkey["tpm2-tpmkey<br/>Key files"]
    crypto["tpm2-crypto<br/>Cryptographic operations"]
    protocol["tpm2-protocol<br/>Wire types and framing"]

    sh --> device & policy & vtpm & tpmkey
    sh & cd --> app
    cd --> device & tpmkey
    app --> device
    sh -->|serve| service
    device & policy & vtpm --> crypto
    crypto & service & tpmkey --> protocol
```

Arrows show selected crate dependencies.

See [tpm2sh] and [tpm2cd] for setup and examples, and [tpm2sh(1)] and
[tpm2cd(1)] for command references.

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
| [tpm2_cli]             | Argument parsing, logging, signals and TPM access   |

## Build

Run `make` with Rust 1.95 or later, `pkg-config`, and the OpenSSL development
files. See [tpm2sh] for Linux libcurl requirements. Build the library
documentation with `cargo doc --workspace --no-deps`.

To use AWS-LC instead of OpenSSL for TPM operations on Linux, run:

```sh
cargo build --locked -p tpm2sh --no-default-features --features aws-lc
```

Use `aws-lc-fips` for TPM operations in FIPS mode. In this build, HTTPS on
Linux requires libcurl 8.14 or later with OpenSSL 3 and a configured FIPS
provider. `tpm2sh` requests `fips=yes` and rejects HTTPS if libcurl cannot
use the provider. On Debian 13, install `openssl-provider-fips` and configure
OpenSSL to load it.

Neither AWS-LC build supports SM2, SM3, P-192 or Brainpool. FIPS mode does
not certify the application.

## Release packages

From a clean checkout, `make package` builds Linux and Windows packages for
ARM64 and x64. On Apple Silicon it also builds the macOS ARM64 archive using
OpenSSL 3 from `OPENSSL_DIR` or Homebrew `openssl@3`. To build only that
archive, run `make package PLATFORMS=darwin-arm64`.

Linux AppImages use a host-native Debian 12 builder with Docker BuildKit or
Apple `container`. The builder cross-compiles foreign targets with GNU GCC
and smoke-tests the extracted payload under QEMU. The payload links with
mold and bundles shared OpenSSL and libgcc. Only `tpm2sh` needs libcurl.
AppImages require glibc 2.36 or later. To run without FUSE, set
`APPIMAGE_EXTRACT_AND_RUN=1`.

Linux ships separate AppImages for `tpm2sh` and `tpm2cd`, each with its own
manual. The macOS and Windows archives contain both programs and manuals.

By default, `make publish` requires all seven packages. To publish from
Linux, copy the macOS archive and its `.sha256` and `.commit` files from the
same release commit into `target/artifacts/` first.

## Contributing

Run `make ci` before submitting [pull requests][prs] against `main`.
Describe the problem, change, and test results. For device changes, include
the TPM model, kernel version, and any skipped checks.

Keep commits focused and sign off with `git commit -s`. Add unit tests only
as runnable Rust examples in rustdoc (doctests), not as `#[test]` functions.
Use the existing seeded tests where applicable.

Send plain-text questions to [tpm-protocol@lists.linux.dev][list]. To
[subscribe] or [unsubscribe], send an empty message to the corresponding
address.

## License

`tpm2sh`, `tpm2cd` and `tpm2_cli` use `GPL-2.0-or-later`. The other crates
use `MIT OR Apache-2.0`.

[tpm2-protocol]: packages/tpm2-protocol
[tpm2-device]: packages/tpm2-device
[tpm2-service]: packages/tpm2-service
[tpm2-crypto]: packages/tpm2-crypto
[tpm2-policy-language]: packages/tpm2-policy-language
[tpm2-tpmkey]: packages/tpm2-tpmkey
[tpm2-vtpm]: packages/tpm2-vtpm
[tpm2_cli]: packages/tpm2-cli
[tpm2cd]: packages/tpm2cd
[tpm2sh]: packages/tpm2sh
[tpm2cd(1)]: packages/tpm2cd/man/man1/tpm2cd.1
[tpm2sh(1)]: packages/tpm2sh/man/man1/tpm2sh.1
[prs]: https://github.com/puavo-org/tpm2-library/pulls
[list]: mailto:tpm-protocol@lists.linux.dev
[subscribe]: mailto:tpm-protocol+subscribe@lists.linux.dev
[unsubscribe]: mailto:tpm-protocol+unsubscribe@lists.linux.dev
