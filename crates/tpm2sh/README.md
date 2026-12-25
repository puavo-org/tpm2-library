# tpm2sh

[tpm2sh(1)] manages TPM 2.0 keys, seals data and verifies attestations.
It can also serve a software TPM.

## Installation

### Linux

The x64 and ARM64 AppImages on [GitHub Releases] include the libcurl shared
library. To build from source, install Rust 1.95 or later, `pkg-config`, and
the development files for OpenSSL and the OpenSSL build of shared libcurl.

```sh
make install PREFIX="$HOME/.local"
```

`make install` includes the man page. `cargo install tpm2sh` does not.

### macOS (Apple Silicon)

Download `tpm2sh-darwin-arm64.tar.gz` and its `.sha256` file from the same
[GitHub Releases] entry. Extract into a trusted directory and keep the two
OpenSSL libraries beside the executable. The binaries are ad hoc signed,
not notarized.

```sh
shasum -a 256 -c tpm2sh-darwin-arm64.tar.gz.sha256 &&
  tar -xzf tpm2sh-darwin-arm64.tar.gz &&
  ./tpm2sh/tpm2sh return-code 0x101
```

Quote verification needs no local TPM. The archive does not include a TPM
driver; see `--device` in [tpm2sh(1)] for device access.

### Windows

Use the ZIP and `.sha256` file from the same release. For ARM64, replace
`x64` with `arm64` in the filename. Extract the entire ZIP into a trusted
location. Keep both OpenSSL DLLs beside `tpm2sh.exe`.

```powershell
$zip = 'tpm2sh-win32-x64.zip'
$expected = (Get-Content "$zip.sha256").Split(' ')[0]
if ((Get-FileHash $zip).Hash -ne $expected) { throw 'Checksum mismatch' }
Expand-Archive $zip -DestinationPath .
.\tpm2sh\tpm2sh.exe algorithm
```

## Usage

See [tpm2sh(1)] for device and server options, return-code decoding, and
examples of signing, sealing and trusted keys.

### Import an OpenPGP signing subkey

Build with `cargo build --locked -p tpm2sh --features openpgp`. This feature
requires the OpenSSL backend and is off by default. Export the secret signing
subkey using its full fingerprint, then import it under an existing TPM
storage parent:

```sh
gpg --armor --export-secret-subkeys "${subkey}!" > signing.asc
target/debug/tpm2sh import "$parent" --subkey "$subkey" --loadable \
    --lock --prompt-password -I signing.asc -O signing.tpm
```

Binary exports work without `--armor`. The backup must contain one certificate
and the selected v4 NIST P-256 or RSA-2048/3072/4096 signing subkey. RSA keys
must use exponent 65537. A dummy primary is accepted; a stub in place of the
selected private subkey is not.

A protected backup prompts for its passphrase on the controlling terminal,
even when the backup comes from stdin. `--prompt-password` separately sets
and confirms the new TPM key authorization. For `tpm2cd`, use `--lock`, a
PIN of 6–32 bytes, and the daemon's configured storage parent. Leave out
`--loadable` to write an importable transfer file instead.

## Examples

- [Remote attestation](examples/attestation): Enroll an attestation key and
  verify a client's quote and boot log. Includes scripts and a sequence diagram.
- [Software TPM for QEMU](examples/finineon): Provision a software TPM and
  verify a guest quote offline with a test CA.

## License

[GPL-2.0-or-later](LICENSE)

[GitHub Releases]: https://github.com/puavo-org/tpm2-library/releases
[tpm2sh(1)]: ../../man/man1/tpm2sh.1
