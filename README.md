# TPM 2.0 library crates

Rust libraries and tools for the Trusted Platform Module (TPM) 2.0.

- [tpm2sh](packages/tpm2sh) manages TPM keys, seals data and runs a software
  TPM ([manual][sh]).
- [tpm2cd](packages/tpm2cd) presents TPM-backed OpenPGP subkeys as a read-only
  smart card through a virtual PC/SC reader ([manual][cd]).

Download binaries from [Releases] or [build from source](#build).
Run `tpm2sh --help` to list commands or `tpm2cd --help` for card options.

With access to a TPM, run `tpm2sh read` to list objects, sessions and
non-volatile indices. To provision a signing subkey, follow the
[card setup guide][card].

## Machine-bound keys

With `tpm2cd`, you can sign on a workstation without attaching a token.
The imported copy of your OpenPGP subkey requires a storage parent fixed
to that workstation's TPM. The original backup remains usable. The
[card policy][cd] requires a PIN and restricts each key to one TPM command.

For sealed data, an organization can delegate approval of new boot states
to a policy signer. After a kernel update, the signer can use
`tpm2sh seal --approve` to append a signed branch for the new boot
measurements without resealing the data. See “Signed branches” and
“Kernel trusted keys” in [tpm2sh(1)][sh].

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

Selected workspace dependencies (dependent → dependency):

```mermaid
flowchart TB
    accTitle: Selected workspace dependencies
    accDescr: The two tools share application, device, and key-file libraries.
    sh["tpm2sh"]
    cd["tpm2cd"]
    app["tpm2_cli"]
    device["tpm2-device"]
    service["tpm2-service"]
    policy["tpm2-policy-language"]
    vtpm["tpm2-vtpm"]
    tpmkey["tpm2-tpmkey"]
    crypto["tpm2-crypto"]
    protocol["tpm2-protocol"]

    sh & cd --> app & device & policy & vtpm & tpmkey
    sh --> service
    app --> device & policy
    device & policy & vtpm --> crypto
    crypto & service & tpmkey --> protocol
```

## Build

Install Rust 1.95 or later, `pkg-config`, `libclang` and the OpenSSL development
files. On Linux, `tpm2sh` also requires development files for shared libcurl
built with OpenSSL.

Run `make` to build the workspace and `make install` to install both tools
and their manuals. See `make help` for the target list.

Build the API documentation with `cargo doc --workspace --no-deps`.

`tpm2cd` and OpenPGP import in `tpm2sh` require the default OpenSSL backend.
On Linux, build `tpm2sh` with `--no-default-features --features aws-lc`
to use AWS-LC for TPM operations. Select `aws-lc-fips` for FIPS mode.
Neither AWS-LC build supports SM2, SM3, P-192 or Brainpool.

On Linux, `tpm2sh` HTTPS in FIPS mode requires libcurl 8.14 or later with
OpenSSL 3 and a configured FIPS provider. FIPS mode does not certify
`tpm2sh`.

## Release packages

From a clean checkout, `make package` builds Linux and Windows packages for
x64 and ARM64, and the macOS ARM64 archive on Apple Silicon. Linux packages
require Docker BuildKit or Apple `container` to build and glibc 2.36 or
later to run. The macOS build uses OpenSSL 3 from `OPENSSL_DIR` or Homebrew.

From a clean checkout of `main`, `make release VERSION=X.Y.Z` bumps the
workspace version if needed, runs validation and signs a local tag.

By default, `make publish` requires packages for all release platforms.
When publishing from Linux, copy the macOS archive and its `.sha256` and
`.commit` files from the same commit to `target/artifacts/`. Follow the
[site publishing reference] for deployment and recovery.

## Contributing

Run `make ci` before submitting a [pull request][prs]. Sign off commits.
Test through the client. Only doctests and the `tpm2-protocol` wire model
suite may call library functions directly.

Send questions to [tpm-protocol@lists.linux.dev][list]
([subscribe], [unsubscribe]).

## License

`tpm2sh` and `tpm2cd` use `GPL-2.0-or-later`. The libraries use
`MIT OR Apache-2.0`.

[tpm2-protocol]: packages/tpm2-protocol
[tpm2-device]: packages/tpm2-device
[tpm2-service]: packages/tpm2-service
[tpm2-crypto]: packages/tpm2-crypto
[tpm2-policy-language]: packages/tpm2-policy-language
[tpm2-tpmkey]: packages/tpm2-tpmkey
[tpm2-vtpm]: packages/tpm2-vtpm
[tpm2_cli]: packages/tpm2-cli
[cd]: packages/tpm2cd/man/man1/tpm2cd.1
[card]: packages/tpm2cd/README.md#provision-a-signing-subkey
[sh]: packages/tpm2sh/man/man1/tpm2sh.1
[Releases]: https://github.com/puavo-org/tpm2-library/releases
[site publishing reference]: packages/tcg-tpm.github.io/README.md#publishing
[prs]: https://github.com/puavo-org/tpm2-library/pulls
[list]: mailto:tpm-protocol@lists.linux.dev
[subscribe]: mailto:tpm-protocol+subscribe@lists.linux.dev
[unsubscribe]: mailto:tpm-protocol+unsubscribe@lists.linux.dev
