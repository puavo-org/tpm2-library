# tpm2sh

[tpm2sh(1)] manages TPM 2.0 keys, seals data and verifies attestations.
On Linux it can also serve a software TPM to QEMU or the kernel.

## Installation

### Linux

Download an x64 or ARM64 AppImage from [GitHub Releases]. Source builds
require Rust 1.95 or later, `pkg-config` and the OpenSSL development files.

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

TPM commands require TPM Base Services and may be restricted by Windows
policy. Save secrets on a volume with persistent ACLs, such as NTFS.

## Usage

`return-code` works offline. `algorithm` queries the selected TPM.
```console
$ tpm2sh return-code 0x101
TPM_RC_FAILURE
$ tpm2sh algorithm
```

See [tpm2sh(1)] for signing, sealing and trusted key examples.

The [Bash attestation server](examples/attestation/server.sh) uses `tpm2sh`
to challenge a client, enroll its attestation key, and verify its quote and
boot log without a local TPM. On macOS, put GNU `realpath` and `base64`,
`socat`, and OpenSSL on `PATH`.

To test without TPM hardware, [run a software TPM](examples/finineon) with
`tpm2sh serve` on a Linux host and use a QEMU guest as the client. The
example also verifies a guest quote offline with a test CA.

## License

[GPL-2.0-or-later](LICENSE)

[GitHub Releases]: https://github.com/puavo-org/tpm2-library/releases
[tpm2sh(1)]: ../../man/man1/tpm2sh.1
