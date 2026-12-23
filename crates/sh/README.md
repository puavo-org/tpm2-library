# tpm2sh

[tpm2sh(1)] manages TPM 2.0 keys, seals data and verifies attestations.
It can also serve a software TPM to QEMU on Linux and macOS, the Linux
kernel vTPM proxy, or a local named pipe on Windows.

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

Quote verification needs no local TPM. To access a TPM, use `--device` or
`TPM2SH_DEVICE` to select a compatible character device. The archive does
not include a driver.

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

TPM commands use TPM Base Services by default and may be restricted by
Windows policy. Use `--pipe` to connect to a local `tpm2sh serve` instance
instead. Save secrets on a volume with persistent ACLs, such as NTFS.

## Usage

`return-code` works offline. `algorithm` queries the selected TPM.

```console
$ tpm2sh return-code 0x101
TPM_RC_FAILURE
$ tpm2sh algorithm
```

See [tpm2sh(1)] for signing, sealing and trusted key examples.

## Examples

- [Remote attestation](examples/attestation): Enroll an attestation key and
  verify a client's quote and boot log. Includes both Bash scripts and a
  sequence diagram. The verifier needs no local TPM.
- [Software TPM for QEMU](examples/finineon): Run `tpm2sh serve` on a Linux
  host and verify a guest quote offline with a test CA.

## License

[GPL-2.0-or-later](LICENSE)

[GitHub Releases]: https://github.com/puavo-org/tpm2-library/releases
[tpm2sh(1)]: ../../man/man1/tpm2sh.1
