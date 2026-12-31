# tpm2cd

[tpm2cd(1)] presents TPM-backed OpenPGP subkeys as a read-only smart card.
It requires the default OpenSSL backend, a TPM and a separately installed
virtual PC/SC reader. FIDO2 support is planned.

Each private-key operation requires fresh PIN verification. A correct PIN
does not establish physical presence or confirm what the user intended to
sign. A touch sensor can establish presence without identifying the user.

The reader protocol carries PINs and decrypted data in cleartext.

## Provision a signing subkey

Keep the Certify key offline as described in the [kernel maintainer guide].
Use a GnuPG `--export-secret-subkeys` backup and the matching public
certificate (`gpg --export`). On the target machine, boot a trusted offline
environment. The importer sees the private subkeys in memory.

This GnuPG example assumes a protected TPM owner hierarchy, an unused PIN
index and a persistent P-256 storage parent at `81000001` with empty
authorization. The `ecc-nist-p256:sha256` template for `tpm2sh create-primary`
supplies the required attributes, SHA-256 Name algorithm and AES-128-CFB
wrapping.

Use a single-purpose v4 RSA or NIST P-256 subkey. Ed25519 and cv25519
are not supported.

```sh
cargo build -p tpm2sh -p tpm2cd
gpg --show-keys --with-subkey-fingerprint card.pgp
# Set SIGN_FPR to the full fingerprint of the [S] subkey.
target/debug/tpm2sh pin 81000001 01500041
target/debug/tpm2sh import --loadable --lock --subkey "$SIGN_FPR" \
    --policy 'secret(01500041) and cc(sign)' \
    -I /media/backup/subkeys.pgp -O sign.tpm 81000001
target/debug/tpm2cd --check card.pgp -s sign.tpm
```

`tpm2sh pin` asks for the TPM owner authorization in hexadecimal. To use
a password manager instead, add `--auth-cmd 'owner:hmac=pass show tpm/owner'`
before `pin`. Enter and confirm the card PIN at the terminal.

For an encrypted subkey, `tpm2sh import` asks for the backup passphrase
unless you supply `--passphrase-cmd`. The card policy requires no separate
TPM key password. Use the same PIN index and storage parent for all
subkeys on the card.

`tpm2cd --check` verifies that the key matches the certificate and that the
TPM can load it. It requires neither a reader nor the card PIN.

For a password-protected parent, use the same helper for import, `--check`
and card startup. Add `--auth-cmd '81000001:hmac=pass show tpm/parent'` before
`import` and `--parent-auth-cmd 'pass show tpm/parent'` to `tpm2cd`.
The helper must print only the password.

Unmount the backup and keep it offline. On Linux, follow the
[isolated reader][reader] instructions to install `card.pgp` and `sign.tpm`
and start `tpm2cd.service`. In the signing user's dedicated GnuPG home,
select the reader as described in [tpm2cd(1)], set
`personal-digest-preferences SHA256` in `gpg.conf` and import only the
public certificate.
Check that the card fingerprint matches and the signing subkey shows
`ssb>` before signing a test tag in a disposable repository:

```sh
gpg --import card.pgp
gpg --card-status
gpg --list-secret-keys --with-subkey-fingerprint
git tag -s -u "${SIGN_FPR}!" -m test card-test
git verify-tag card-test
```

## Repeat a decryption or SSH authentication

GnuPG 2.4.7 remembers PIN verification after the card has consumed it.
Before the next decryption or SSH authentication, run this command in the
same GnuPG home and check for an `OK` response:

```sh
gpg-connect-agent 'scd passwd --clear OPENPGP.2' /bye
```

This clears the verification state without changing the PIN or retry count.
Signing uses a separate verification.

## OpenPGP request path

```mermaid
flowchart TB
    accTitle: OpenPGP requests through tpm2cd
    accDescr: GnuPG reaches TPM-backed keys through vpcd and tpm2cd.
    gpg["GnuPG (scdaemon)"]
    reader["PC/SC reader (vpcd)"]
    tpm["TPM"]

    subgraph daemon [tpm2cd]
        serve["serve()"]
        exchange["Card::exchange()"]
        dispatch["Card::dispatch()"]
        execute["Key::execute()"]
        device["TpmDevice"]

        serve --> exchange --> dispatch
        dispatch -->|Private-key operation| execute
        execute --> device
    end

    gpg --> reader
    reader -->|OpenPGP APDUs over loopback| serve
    device --> tpm
```

[tpm2cd(1)]: man/man1/tpm2cd.1
[kernel maintainer guide]:
  https://docs.kernel.org/process/maintainer-pgp-guide.html
[reader]:
  https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2cd/systemd
