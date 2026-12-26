# tpm2cd

[tpm2cd(1)] presents TPM-backed signing, encryption and authentication subkeys
as a read-only OpenPGP card. Git, GnuPG and SSH use the usual `gpg-agent` and
`scdaemon`. No replacement agent or GnuPG plugin is required.

```mermaid
flowchart TB
    accTitle: How Git and SSH reach the TPM
    accDescr: Git and SSH reach the TPM through a virtual OpenPGP card.
    Git --> gpg --> agent["gpg-agent"]
    ssh["SSH client"] -->|Agent socket| agent
    agent --> scdaemon --> reader["PC/SC reader (vpcd)"]
    reader <-->|Loopback| cd["tpm2cd"]
    keys["Public certificate and TPMKeys"] --> cd
    cd --> TPM
```

## Requirements

Install GnuPG with `gpg` on `PATH`, `scdaemon` and a compatible virtual PC/SC
reader. On Debian, install `pcscd` and `vsmartcard-vpcd`. Restart `pcscd` if
it was running when you installed the driver. This can interrupt other cards.

See [tpm2cd(1)] for TPM device selection on Linux, macOS and Windows. The
release packages do not install reader drivers or emulate a TPM.

Build with `cargo build --release -p tpm2cd`. On Linux, select AWS-LC with
`--no-default-features --features aws-lc`, or `aws-lc-fips` for FIPS mode.
The FIPS build checks AWS-LC at startup and needs no OpenSSL FIPS provider.
This does not certify the card, reader or GnuPG.

## Prepare the subkeys

Export one public certificate with `gpg --export "$PRIMARY_FPR" > card.pgp`.
Supply a loadable TPMKey for each matching version 4 subkey, up to one each
for signing, encryption and authentication. The certificate's subkey usage
selects the card slot. See [tpm2cd(1)] for supported algorithms; Ed25519 and
Curve25519 are not supported. The daemon neither creates subkey bindings nor
reads OpenPGP secret backups. A public certificate cannot transfer a private
key from a hardware token. Keep the original offline backup.

Run `tpm2sh import --loadable` on the target TPM with the original private
keys; the daemon cannot load importable transfer files. For a transient
parent handle or the owner hierarchy, the daemon recreates the TCG H-2
ECC NIST P-256 storage primary in the owner hierarchy. A persistent ECC
storage parent must be available at its recorded handle. The parent
authorization must be empty, as must the owner hierarchy authorization if
the daemon recreates the primary.

Use the same 6–32 byte PIN for all slots. Policy-bound and
dictionary-attack-exempt keys are not supported; use `--lock` when importing.
For a GnuPG secret signing subkey backup, see “Import an OpenPGP signing
subkey” in the [tpm2sh README][shell].

If you have the matching private subkeys in PEM format, provision them on a
trusted machine with `tpm2sh`. `PIN_HEX` is the PIN's hex encoding, not the
PIN typed at the GnuPG prompt. The `--password` argument may be visible to
local processes during provisioning. `TPM2SH_VTPM` caches the parent context
across `tpm2sh` commands; it does not emulate the TPM. For example, for two
RSA-2048 keys and a P-256 encryption key:

```sh
export TPM2SH_VTPM=$(mktemp -d)
parent=$(tpm2sh create-primary ecc-nist-p256:sha256)
tpm2sh import "$parent" rsa-2048:sha256:rsassa --lock --password "$PIN_HEX" \
    --loadable -I sign.pem -O sign.tpm
tpm2sh import "$parent" ecc-nist-p256:sha256:ecdh --lock --password "$PIN_HEX" \
    --loadable -I decrypt.pem -O decrypt.tpm
tpm2sh import "$parent" rsa-2048:sha256:rsassa --lock --password "$PIN_HEX" \
    --loadable -I auth.pem -O auth.tpm
```

## Use the card

Use a separate `GNUPGHOME` if another token already holds these subkeys or if
`scdaemon` selects a specific physical reader. Import only the public
certificate into that home. On Linux, put these lines in `scdaemon.conf`
for the first virtual slot, then run `gpgconf --kill scdaemon` in that home:

```text
disable-ccid
pcsc-shared
reader-port Virtual PCD 00 00
```

Run the daemon in the foreground with the certificate and at least one key.
The encryption subkey fills the card's decryption slot. For key options,
positional keys and the reader port, see [tpm2cd(1)].

The virtual reader carries PINs and decrypted data in cleartext. On shared
Linux hosts, use the [isolated reader setup][reader]: stock `vpcd` listens on
all IPv4 interfaces even though `tpm2cd` connects over loopback.

```sh
tpm2cd card.pgp --sign sign.tpm --encrypt decrypt.tpm --authenticate auth.tpm
```

In another terminal with the same `GNUPGHOME`, check the fingerprints and
select the signing subkey explicitly. Set `personal-digest-preferences SHA256`
in that home's `gpg.conf` if GnuPG chooses another digest.

```sh
gpg --import card.pgp
gpg --card-status
git -c gpg.format=openpgp -c user.signingkey="${SIGN_FPR}!" tag -s v1 -m v1
git verify-tag v1
```

The TPM checks the PIN on each private operation. Decryption and
authentication share it for up to 30 seconds, and a card reset clears both.
The TPM retry counter shows remaining lockout-protected attempts; at zero,
GnuPG reports a blocked PIN without sending the private command. The signature
counter resets when the daemon exits. Restart after a reader disconnect or
certificate change.

[tpm2cd(1)]: man/man1/tpm2cd.1
[shell]: https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2sh
[reader]:
  https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2cd/systemd
