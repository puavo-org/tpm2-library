# TPM 2.0 library crates

```mermaid
---
config:
  block:
    padding: 4
---
block-beta
    columns 4
    block:entry
        columns 1
        entryTitle["Entry points"]
        sh("tpm2sh")
        service("tpm2-service")
        space
    end
    block:logic
        columns 1
        servicesTitle["Services"]
        device("tpm2-device")
        policy("tpm2-policy-language")
        vtpm("tpm2-vtpm")
    end
    block:primitives
        columns 1
        primitivesTitle["Primitives"]
        crypto("tpm2-crypto")
        tpmkey("tpm2-tpmkey")
        space
    end
    block:wire
        columns 1
        protocolTitle["Protocol"]
        protocol("tpm2-protocol")
        space:2
    end

    classDef layer fill:#94a3b812,stroke:#94a3b870,rx:10,ry:10
    classDef heading fill:none,stroke:none,font-weight:bold
    classDef blue fill:#dbeafe,stroke:#6395d5,color:#173e70
    classDef teal fill:#d4f4ec,stroke:#54a795,color:#154e48
    classDef violet fill:#ebe5ff,stroke:#9983d0,color:#443178
    classDef slate fill:#e7edf3,stroke:#8b98a5,color:#24374a
    classDef inner rx:14px,ry:14px,padding-block:4px
    classDef center display:block,min-width:10em,text-align:center

    class entry,logic,primitives,wire layer
    class entryTitle,servicesTitle,primitivesTitle,protocolTitle heading
    class sh,service blue
    class device,policy,vtpm teal
    class crypto,tpmkey violet
    class protocol slate
    class entryTitle,servicesTitle,primitivesTitle,protocolTitle center
    class sh,service,device,policy,vtpm,crypto,tpmkey,protocol center
    class sh,service,device,policy,vtpm,crypto,tpmkey,protocol inner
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

`tpm2-protocol` and both `tpm2-service` dispatch APIs need only `core`.
The caller drives the polling API. Only the host adapters require `std`.

## Build

Run `make` with Rust 1.95 or later, `pkg-config`, and the OpenSSL development
files. Build the library documentation with `cargo doc --workspace --no-deps`.
For EK certificate discovery, `tpm2sh` uses libcurl for HTTP and HTTPS and
validates the downloaded certificates and revocation data separately. On
Linux it requires the libcurl shared library built with OpenSSL and its
development files.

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
mold and bundles shared OpenSSL, libcurl and libgcc. AppImages require glibc
2.36 or later. Set `APPIMAGE_EXTRACT_AND_RUN=1` to run one without FUSE.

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
