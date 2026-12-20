# tpm2sh

[tpm2sh(1)] manages TPM 2.0 keys, signs messages, seals data and verifies
attestations. On Linux, `serve` exposes a software TPM through a QEMU socket
or a kernel TPM character device.

## Installation

### Linux

Download an x64 or ARM64 AppImage from [GitHub Releases]. Source builds
require Rust 1.95 or later, `pkg-config` and the OpenSSL development files.

```sh
make install PREFIX="$HOME/.local"
```

`make install` writes `bin/tpm2sh` and `share/man/man1/tpm2sh.1` under
`PREFIX`. `cargo install tpm2sh` installs only the executable.

### Windows

Use the ZIP and `.sha256` file from the same release. For ARM64, replace
`x64` with `arm64` in the filename. Extract the entire ZIP into a trusted
location. Keep both OpenSSL DLLs beside `tpm2sh.exe`.

```powershell
$zip = 'tpm2sh-win32-x64.zip'
$expected = (Get-Content "$zip.sha256").Split(' ')[0]
if ((Get-FileHash $zip).Hash -ne $expected) { throw 'Checksum mismatch' }
Expand-Archive $zip -DestinationPath .
Set-Location tpm2sh
.\tpm2sh.exe return-code 0x101
.\tpm2sh.exe algorithm
.\tpm2sh.exe random 32 -O seed.bin
```

TPM Base Services (TBS) must be running, and Windows policy may restrict
individual commands. Write binary output to a volume with persistent access
control lists, such as NTFS.

## Usage

```console
$ tpm2sh return-code 0x101
TPM_RC_FAILURE
$ tpm2sh -d /dev/tpmrm0 algorithm
```

Seal three bytes under the owner hierarchy, load them through a context
cache and unseal them:

```sh
(
    set -eu
    dir=$(mktemp -d)
    trap 'rm -rf -- "$dir"' EXIT
    export TPM2SH_VTPM="$dir/cache"
    auth=$(openssl rand -hex 32)
    tpm2sh seal owner sha256 --data aabbcc --password "$auth" -O "$dir/key"
    handle=$(tpm2sh load owner -I "$dir/key")
    tpm2sh -A "$handle:hmac:$auth" unseal "$handle"
)
```

[tpm2sh(1)] describes every command, the policy language, remote
attestation, kernel trusted keys and the TPM emulator.
[`examples/attestation`](examples/attestation) runs enrollment, credential
activation and quote verification between a client and a verifier over
TCP.
[`examples/finineon`](examples/finineon) provisions a GOATIP LSB 9672
emulator and verifies a guest quote offline using a test CA.

## License

[GPL-2.0-or-later](LICENSE)

[GitHub Releases]: https://github.com/puavo-org/tpm2-library/releases
[tpm2sh(1)]: ../../man/man1/tpm2sh.1
