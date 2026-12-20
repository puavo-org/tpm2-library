# tpm2-library

Rust libraries for the Trusted Platform Module (TPM) 2.0 and [tpm2sh(1)],
a command-line utility for Linux and Windows.

[tpm2sh] covers installation and the first commands. [tpm2sh(1)] describes
remote attestation, policies, kernel trusted keys and TPM emulation for QEMU
or the Linux vTPM proxy.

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
`tpm2-crypto` uses OpenSSL by default.

## Build and test

```sh
make
make ci
cargo doc --workspace --no-deps
```

Select exactly one host crypto backend. The default (`openssl`) keeps all
existing algorithms. For AWS-LC on Linux, choose one of these builds:

```sh
cargo build --locked -p tpm2sh --no-default-features --features aws-lc
cargo build --locked -p tpm2sh --no-default-features --features aws-lc-fips
```

Both AWS-LC builds use the `openssl` crate's AWS-LC bindings and omit host
support for SM2, SM3, P-192 and Brainpool. EK verification requires RSA
PKCS#1 or ECDSA signatures with SHA-256, SHA-384 or SHA-512, and issuer-signed
OCSP responses or valid CRLs.

For HTTPS certificate downloads, rustls uses `ring` by default and `aws-lc-rs`
with either AWS-LC backend. Before running commands, `aws-lc-fips` checks that
both host crypto and rustls are in FIPS mode. These checks do not certify the
application or restrict all calls to approved services.

`make ci` checks README line lengths, builds with `Cargo.lock`, runs the
protocol wire tests and the shell selftest, checks Clippy and rustfmt, and
builds and tests the API documentation. It exercises all three backends and
requires CMake, Go and libclang in addition to the OpenSSL build dependencies.
No TPM is required. On macOS, the checks run in a Linux container. Set
`CONTAINER` to select the container runtime. `CI_MSRV=1 make ci` also uses
`rustup` to build and run the wire tests with the Rust version in `Cargo.toml`.

From a clean checkout, `make ci CI_PACKAGE=1` also builds and verifies the
four release packages below. To check just the Windows builds, run:

```sh
make ci CI_PACKAGE=1 PLATFORMS='win32-x64 win32-arm64'
```

Windows packaging checks the architecture and imports of the executable and
both DLLs. When the target CPU matches the Linux host, the build also requires
Wine to run `tpm2sh.exe --version` from the extracted ZIP in a fresh prefix.
To test TPM access through TBS, run the PowerShell example in [tpm2sh] on
Windows.

### Replaying tests

On Linux, `tpm2sh selftest` checks direct and cached operations and verifies
rollback against a snapshot. It uses a fresh in-process emulator.

Replay a case with its reported seed and step count. CI uses seed `0x1234`.

```sh
cargo run -p tpm2sh --features selftest -- \
    selftest --seed 0x1234 --cases 1 --steps 16
```

To replay the protocol tests:

```sh
cargo test -p tpm2-protocol --test message --test return_code -- --seed 0x1234
```

## Contributing

Run `make ci` before submitting [pull requests][prs] against `main`.
Describe the problem, change, and test results. For device changes, include
the TPM model, kernel version, and any skipped checks.

Test with seeded randomized runs that replay from their seed: the wire tests
in `crates/protocol/tests` and `tpm2sh selftest`. Doc tests compile and run
the examples in the API documentation. Do not add `#[test]` unit tests.

Keep platform integration for TPM services in [tpm2-service], independent of
`tpm2sh` and its emulator. Contributions to each crate use that crate's license.

Keep each commit to one logical change. Start the subject with the subsystem
and an imperative summary, for example `device: Check response sizes`. Explain
the cause in the body, wrap it at 72 columns, and sign off with `git commit -s`.

Use `//!` for crates and modules and `///` for items. Document inputs, return
values, and failure conditions. Link error variants from an `# Errors` section.
Keep Markdown lines within 80 columns.

Send plain-text questions to [tpm-protocol@lists.linux.dev][list]. To
[subscribe] or [unsubscribe], send an empty message to the corresponding
address.

## Releases

All crates share a version. API or ABI breaks require a major release.

On a clean `main` branch, run `scripts/release.sh <next-version>`. The script
updates the version and manual page, runs CI, commits the changes, and signs a
Git tag. Publish the crates separately in dependency order:

1. `tpm2-protocol`
2. `tpm2-crypto` and `tpm2-tpmkey`
3. `tpm2-device`, `tpm2-policy-language`, and `tpm2-vtpm`
4. `tpm2-service`
5. `tpm2sh`

After pushing the commit and tag, check out the tag in a clean tree. Build the
release artifacts, inspect them in `target/artifacts`, then publish them:

```sh
make package
make publish
```

`make package` builds these files from a Git archive of `HEAD`:

| System  | x64                         | ARM64                         |
| ------- | --------------------------- | ----------------------------- |
| Linux   | `tpm2sh-linux-x64.AppImage` | `tpm2sh-linux-arm64.AppImage` |
| Windows | `tpm2sh-win32-x64.zip`      | `tpm2sh-win32-arm64.zip`      |

Each package has a `.sha256` checksum and a `.commit` file containing the
source commit ID. `PLATFORMS` selects a space-separated subset for packaging
and publishing. For example, `make package PLATFORMS=win32-arm64` builds only
the Windows ARM64 ZIP. The experimental `darwin-arm64` target is opt-in.

Linux packages use Docker on Linux and `container` on macOS. Building for a
foreign architecture requires emulation. The build runs `tpm2sh --version`
from each AppImage or its extracted contents.

Windows packages require Zig, `cargo-zigbuild`, Clippy, `llvm-readobj`,
`curl`, `gpg`, `gpgv`, `shasum`, `tar`, `zstd`, `zip`, and `unzip` on the
build host. Install the Rust targets and cross-build driver with:

```sh
rustup target add x86_64-pc-windows-gnu aarch64-pc-windows-gnullvm
cargo install --locked cargo-zigbuild --version 0.23.0
```

The build downloads prebuilt OpenSSL packages from MSYS2 (CLANG64 for x64,
CLANGARM64 for ARM64). Before extraction, it checks the pinned SHA-256 digests
of the package and signing key and verifies the detached signature. Each ZIP
includes `tpm2sh.exe`, the `libcrypto` and `libssl` DLLs, the manual, README,
and licenses. No separate OpenSSL installation is needed on Windows.

`make publish` requires `gh`, `jq`, and a signed version tag at `HEAD`. It
builds missing packages, reuses complete packages, and rejects incomplete
packages, wrong commit IDs, or incorrect checksums. Run `make package` to
replace stale files. `make publish` checks the remote tag and the draft
release assets before publishing. Set `GH_REPO=OWNER/REPO` to select a fork.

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
