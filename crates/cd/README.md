# tpm2cd

`tpm2cd` presents TPM-backed signing, encryption and authentication subkeys
as a read-only OpenPGP card. Git and GnuPG use the usual `gpg-agent` and
`scdaemon`. No replacement agent or GnuPG plugin is required.

```mermaid
flowchart LR
    Git --> gpg --> agent["gpg-agent"] --> scdaemon
    scdaemon --> pcsc["PC/SC"] --> vpcd
    vpcd <-->|localhost| cd["tpm2cd"]
    cert["Public certificate"] --> cd
    keys["TPMKey files"] --> cd
    cd --> TPM
```

## Requirements

Install GnuPG with `gpg` on `PATH`, `scdaemon` and a compatible virtual PC/SC
reader. On Debian, install `pcscd` and `vsmartcard-vpcd`. Restart `pcscd` if
it was running when you installed the driver. This can interrupt other cards.

Linux defaults to `/dev/tpmrm0`. On Linux and macOS, `--device` overrides
`TPM2CD_DEVICE`. macOS requires an explicit TPM character device. Windows uses
TPM Base Services. The virtual reader and TPM must be available separately;
the release packages do not install drivers or emulate a TPM.

Build with `cargo build --release -p tpm2cd`. As with `tpm2sh`, use
`--no-default-features --features aws-lc` or `aws-lc-fips` on Linux to select
that backend. The FIPS build requires an active FIPS provider. This does not
certify the card, reader or GnuPG.

## Prepare the subkeys

Export one public certificate with `gpg --export "$PRIMARY_FPR" > card.pgp`.
For each slot, supply a TPMKey file for the **same subkey**. The daemon uses
`gpg --show-keys` to match the public parameters and usage and to obtain the
version 4 fingerprint and creation time. It does not import the certificate,
create subkey bindings or read an OpenPGP secret key backup.

Supported keys are RSA (2048, 3072 or 4096 bits, exponent 65537) and NIST
P-256, subject to TPM support. Signing and authentication use SHA-256 with
RSASSA or ECDSA. Decryption uses RSAES or ECDH. Ed25519 and Curve25519 keys
cannot be used. A public certificate alone cannot transfer a private key
from a hardware token. Keep the original offline backup.

If you have the matching private subkeys in PEM format, provision them on a
trusted machine with `tpm2sh`. Use the same 6–32 byte PIN for all slots.
`PIN_HEX` is its hex encoding, not the PIN typed at the GnuPG prompt. The
`--password` argument may be visible to local processes during provisioning.
Use a private `TPM2SH_VTPM` directory to retain the parent across commands.
For example, for two RSA-2048 keys and a P-256 encryption key:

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

`--loadable` does the TPM import during provisioning. Omit it to create an
importable TPMKey instead. `tpm2cd` imports that file once at startup and
keeps the wrapped result in memory. Neither format is rewritten. Both need
the original storage parent. For transient parent handles the daemon
recreates the default owner ECC primary. A persistent parent must be
available at its recorded handle. Parent authorization must be empty.
Policy-bound and dictionary-attack-exempt keys are not supported.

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

Start the daemon in the foreground. Omit unused slots. `--port` selects the
local reader port (default 35963). Run only with trusted local users and a
trusted reader: the virtual reader protocol uses unauthenticated loopback
TCP and carries PINs and decrypted data in cleartext.

```sh
tpm2cd --certificate card.pgp --sign sign.tpm --decrypt decrypt.tpm \
    --authenticate auth.tpm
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

The TPM checks the PIN on the private operation, not on the card's `VERIFY`
command. Each signature requires a PIN. Decryption and authentication share
a PIN for up to 30 seconds. A card reset clears both PINs. The displayed
retry count is not the TPM lockout counter. Incorrect PINs can trigger TPM
lockout. The signature counter resets when the daemon exits. Restart the
daemon after a reader disconnect or certificate change.
