# tpm2sh

[tpm2sh(1)] manages TPM 2.0 keys, seals data, verifies attestations and
runs a software TPM.

## Installation

Download Linux AppImages or macOS and Windows archives from [Releases].
Verify the checksum before running or extracting a package. Keep the bundled
OpenSSL libraries beside the executables on macOS and Windows. The Apple
Silicon binaries are ad hoc signed, not notarized.

See the [build requirements][build] for source installs. `make install`
installs the man page; `cargo install tpm2sh` installs only the executable.

## Example files

- [Remote attestation](examples/attestation): client and verifier scripts.
- [Finineon](examples/finineon): software TPM profile and test CA.

## License

[GPL-2.0-or-later](LICENSE)

[Releases]: https://github.com/puavo-org/tpm2-library/releases
[build]: https://github.com/puavo-org/tpm2-library#build
[tpm2sh(1)]: man/man1/tpm2sh.1
