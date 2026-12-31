# tpm2sh

Use `tpm2sh` to inspect a TPM 2.0, create keys, seal data to a boot state or
verify a quote. You can also run a software TPM for a guest. See [tpm2sh(1)]
for command syntax, authorization, file formats and platform limits.

## Installation

Download the binary for your system and its `.sha256` file from [Releases].
Check the SHA-256 digest before running or extracting the package.

- Linux (x64 or ARM64): make the AppImage executable. Put it on your `PATH`
  as `tpm2sh` to use the commands below.
- macOS (Apple Silicon) and Windows (x64 or ARM64): extract the archive and
  keep the OpenSSL libraries beside the executables. Add the directory to
  `PATH`. The Apple Silicon binaries are ad hoc signed, not notarized.

After [building from source][build], run `make install` from the workspace
root for both tools and manuals. `cargo install tpm2sh` installs only `tpm2sh`.

These checks need no TPM. The last command prints `TPM_RC_FAILURE` and
exits successfully: it decodes an error number, not a live TPM response.

```sh
tpm2sh --version
tpm2sh --help
tpm2sh read --help
tpm2sh return-code 0x101
```

## Choose a TPM and inspect it

- Linux opens `/dev/tpmrm0` by default. To use a different resource manager
  device, put `-d /dev/tpmrm1` before the command or set `TPM2SH_DEVICE`.
  Check that your account has read and write access to the selected device.
- macOS has no default device. Supply a TPM character device with `-d` or
  `TPM2SH_DEVICE`, or run `serve` and use the TPM from a QEMU guest. The
  QEMU control socket is not a device for `-d`.
- Windows uses TPM Base Services. To use a running software TPM instead,
  give its pipe name before the command, as in `tpm2sh --pipe lab read`.

`tpm2sh read` lists objects, sessions and nonvolatile indices, not their data.
To read platform configuration registers (PCRs) from an allocated SHA-256
bank, run:

```sh
tpm2sh read --pcrs sha256:0,2,7
```

Expect one `sha256:index` and hexadecimal digest per line. These readings
are unsigned. A verifier needs a reference from a trusted boot, not a copy
of the values a client presents for verification.

## Seal and recover a test message

Run this in a POSIX shell on a test TPM with an empty owner authorization,
P-256 storage support and SHA-256 PCR 7. The policy permits unsealing while
PCR 7 matches its value at creation. It does **not** require a password.
Anyone with the file and access to that TPM in the matching state can
recover the message. Use test data only.

```sh
(
    set -eu
    umask 077
    unset TPM2SH_AUTH
    work=$(mktemp -d)
    printf 'Files: %s\n' "$work"
    cd "$work"
    export TPM2SH_VTPM="$PWD/cache"
    printf 'test message\n' > message
    tpm2sh seal owner sha256 -I message -O sealed.pem \
        --policy 'pcr(sha256:7) and cc(unseal)'
    handle=$(tpm2sh load owner -I sealed.pem)
    tpm2sh unseal "$handle" -O recovered
    cmp message recovered
)
```

`-I` preserves the final newline. `-O` on `unseal` writes the original bytes
rather than printing hex. `cmp` is silent on a match. Remove the printed
temporary directory when you finish.

`seal` writes a TPMKey file. `load` recreates the owner storage primary and
prints the sealed object's handle. The context cache (`TPM2SH_VTPM` or
`--vtpm`) lets `unseal` reuse that handle and replay the policy. It is not
a software TPM. After a TPM reset, reload the file under the same parent
with a fresh cache. PCR 7 must still match.

## More examples

- [Approve a new boot state](examples/signed-policy) without resealing.
- [Remote attestation](examples/attestation): enroll a key and verify a
  quote and firmware event log against a trusted baseline.
- [Finineon](examples/finineon): provision a software TPM with a test CA
  and connect a guest or local client.

## License

[GPL-2.0-or-later](LICENSE)

[Releases]: https://github.com/puavo-org/tpm2-library/releases
[build]: https://github.com/puavo-org/tpm2-library#build
[tpm2sh(1)]: man/man1/tpm2sh.1
