# TCG-TPM Rust crates

Use a Trusted Platform Module (TPM) 2.0 to keep a signing key on one
workstation or to release a secret only after an approved boot. The
[Rust crates](#libraries) implement the wire protocol, command execution,
authorization policies and key formats used by two tools:

- [tpm2sh](packages/tpm2sh) manages keys, seals data, verifies attestation
  evidence and runs a software TPM. See [tpm2sh(1)][sh].
- [tpm2cd](packages/tpm2cd) presents TPM-backed OpenPGP subkeys to clients
  such as GnuPG through a virtual PC/SC reader. See [tpm2cd(1)][cd].

## Get started

[Download a release][Releases] or [build from source](#build). To check
the installation without a TPM, decode a TPM return code:

```sh
tpm2sh return-code 0x101
```

The command prints `TPM_RC_FAILURE` and exits successfully. With a TPM,
run `tpm2sh read` to list objects, sessions and nonvolatile indices.
See [tpm2sh(1)][sh] for device selection and platform defaults.

- [Provision a signing subkey][card] and verify it before starting a reader.
- [Approve a new boot state][signed] without unsealing the secret.
- [Check a remote TPM][attestation] with the client and verifier scripts.
- [Run a software TPM][finineon] with a test manufacturer certificate.

## Machine-bound keys

Use `tpm2cd` with a different signing subkey on each workstation. The
imported subkey requires a storage parent fixed to that TPM. Copying the
TPMKey file to another machine does not transfer the key. Keep the OpenPGP
backup offline: anyone who can use it can import a separate copy without
the workstation's policy.

The card requires fresh PIN verification for each private-key operation.
Each subkey's policy also limits it to one TPM command. Knowing a PIN
does not prove that someone is at the keyboard or that they intended to
sign a particular message. A token's touch sensor can establish physical
presence without identifying who touched it. The card does not provide
that touch check. On Linux, `tpm2cd --fido2` supports experimental FIDO2
discovery only. It cannot create or use credentials.

## Delegating policy approval

An update can change a platform configuration register (PCR) that
protects a disk key. If the key was sealed with `TPM2_PolicyAuthorize`,
the designated signer can approve another policy branch for the new
boot state. The TPM checks the branch against its current state and
the signer's approval. The sealed object stays the same.

`tpm2sh seal --approve` adds a signed branch to the TPMKey file offline.
The old branch remains valid. At boot, the client can replay the embedded
policy without contacting the signer. On Linux, `tpm2sh load --kernel`
requires a kernel that can replay the policy. See “Kernel trusted keys”
in [tpm2sh(1)][sh].

### What a signing service could enforce

These are possible uses of a signing service. `tpm2cd` currently accepts
only the PIN and command policy described above.

- **Enrollment.** An organization could provision a distinct key per
  enrolled workstation and require approval for its use. A signer could
  check evidence of that workstation's identity and network presence
  before approving a machine-specific policy. A saved approval alone
  says nothing about whether the workstation is still on that network.
- **Presence.** A separate device could require a touch before
  approving a specific request. On platforms that expose a physical
  presence signal to the TPM, a daemon could handle platform-specific
  steps for `TPM2_PolicyPhysicalPresence`. The TPM requires the signal
  at authorization time; a daemon cannot substitute a PIN for it.
- **Lifetime.** A signer could renew approval for a long-lived key
  without replacing it, or approve a disposable key for one job.
  `TPM2_PolicyCounterTimer` can check a window on the TPM clock when a
  branch runs. That check does not erase the key or set a wall-clock
  expiry. A separate form, introduced in version 1.83 of the TPM
  specification, can limit the policy session's lifetime by comparing
  the `Time` field rather than `Clock` (Part 3, section 23.10).

See the [TCG specification][tcg], Part 1 (authorization policies) and
Part 3 (policy commands), for the underlying TPM checks.

## Libraries

| Crate                  | Purpose                                            |
| ---------------------- | -------------------------------------------------- |
| [tpm2-protocol]        | Encode TPM types and parse commands and responses. |
| [tpm2-device]          | Send commands and manage authorization sessions.   |
| [tpm2-service]         | Dispatch commands to a software TPM.               |
| [tpm2-crypto]          | Compute Names, hashes, HMACs and derived keys.     |
| [tpm2-policy-language] | Compile expressions into commands and digests.     |
| [tpm2-tpmkey]          | Read and write TPMKey files in PEM or DER.         |
| [tpm2-vtpm]            | Map virtual handles to saved object contexts.      |
| [tpm2_cli]             | Share CLI parsing and TPM access between tools.    |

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

Install Rust 1.95 or later, a C toolchain, Make, `pkg-config`, `libclang`
and the OpenSSL development files. On Linux, install the development
files for the shared, OpenSSL-backed libcurl as well.

```sh
make
target/debug/tpm2sh --help
target/debug/tpm2cd --help
cargo doc --workspace --no-deps
```

Run `make install` to build release binaries and install both tools and
their manuals under `/usr/local`. To install for one user instead, run
`make install PREFIX="$HOME/.local"`. Run `make help` to list targets.

### Crypto backends

Keep the default OpenSSL backend for `tpm2cd` and OpenPGP import in
`tpm2sh`. To build just `tpm2sh` on Linux with AWS-LC for TPM operations:

```sh
cargo build -p tpm2sh --no-default-features --features aws-lc
```

Use `aws-lc-fips` instead of `aws-lc` for FIPS mode. Both omit SM2, SM3,
P-192 and Brainpool. The Linux HTTPS client still uses libcurl. In FIPS
mode it requires libcurl 8.14 or later with OpenSSL 3 and a configured
FIPS provider. Selecting this mode does not certify `tpm2sh`.

## Release packages

Linux releases provide separate AppImages for each tool on x64 and
ARM64. The Windows ZIP archives (x64 and ARM64) and macOS archive
(Apple Silicon) contain both tools. See the [installation instructions]
for checksums and runtime requirements.

Maintainers: see [packaging and publishing][site publishing reference]
for the build hosts, signed tag, release assets and website deployment.

## Contributing

Run `make check` for a build and Clippy. Run `make ci` before submitting
a [pull request][prs]. It checks the website and manuals, runs software
TPM selftests and builds and tests the API documentation across all
three crypto backends. On macOS, the Linux checks use Apple `container`
by default.

Sign off commits. Test through the client. Only doctests and the
`tpm2-protocol` wire model suite may call library functions directly.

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
[installation instructions]: packages/tpm2sh/README.md#installation
[signed]: packages/tpm2sh/examples/signed-policy
[attestation]: packages/tpm2sh/examples/attestation
[finineon]: packages/tpm2sh/examples/finineon
[tcg]: https://trustedcomputinggroup.org/resource/tpm-library-specification/
[cd]: packages/tpm2cd/man/man1/tpm2cd.1
[card]: packages/tpm2cd/README.md#provision-a-signing-subkey
[sh]: packages/tpm2sh/man/man1/tpm2sh.1
[Releases]: https://github.com/puavo-org/tpm2-library/releases
[site publishing reference]: packages/tcg-tpm.github.io/README.md#publishing
[prs]: https://github.com/puavo-org/tpm2-library/pulls
[list]: mailto:tpm-protocol@lists.linux.dev
[subscribe]: mailto:tpm-protocol+subscribe@lists.linux.dev
[unsubscribe]: mailto:tpm-protocol+unsubscribe@lists.linux.dev
