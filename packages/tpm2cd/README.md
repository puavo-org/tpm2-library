# tpm2cd

[tpm2cd(1)] presents up to three TPM-backed OpenPGP subkeys to GnuPG as a
read-only smart card: one each for signing, decryption and authentication.
Use `tpm2sh` to provision the keys. The card cannot generate keys, write
card data or change the PIN. On Linux, `tpm2cd` also supports experimental
FIDO2 discovery.

The TPM checks the PIN for each private-key operation. A PIN alone proves
neither physical presence nor intent to sign. The reader protocol carries
PINs and decrypted data in cleartext. Isolate the reader **before** sending
a PIN; loopback alone is not isolation.

## Select applications

Select `--openpgp <certificate>`, `--fido2` (Linux only) or both. At least
one application is required even with `--check`. When both run concurrently,
a failure in either application or a reader disconnect stops both.

For OpenPGP, pass the public certificate with `--openpgp`, not as a
positional argument. Specify at least one slot with `-s`, `-e` or `-a`.
Use `--vpcd-port <port>` if the reader listens on a port other than 35963.
The slot and port options, `--parent-auth-cmd`, `--parent-auth-format`,
`--device` and `--pipe` all require `--openpgp`.

On Linux, `--fido2` registers a virtual HID device through UHID. It supports
only `INIT`, `PING` and `authenticatorGetInfo`. It cannot create or use
credentials, handle PINs, serve U2F requests, verify user presence or sign.
FIDO2 alone needs neither a TPM nor a reader.

```sh
tpm2cd --check --fido2
tpm2cd --fido2
```

The first command opens `/dev/uhid` for reading and writing without
registering a device. The second runs discovery until stopped. Add `--fido2`
to a `tpm2cd --check --openpgp` command below to check both applications
without registering a device or connecting to a reader.

## Before you start with OpenPGP

- Use `tpm2sh` and `tpm2cd` from the [release packages] or [build from source].
  Both the card and OpenPGP import require the default OpenSSL backend.
  Put both tools on `PATH` or use the paths in `target/debug/` after running
  `cargo build --locked -p tpm2sh -p tpm2cd`.
- You need access to the same TPM 2.0 for provisioning and card use. It must
  support salted sessions, `PIN_FAIL` NV indices and the chosen key type.
  Protect the TPM owner hierarchy first. Keep its authorization separate
  from the PIN: the owner can reset the retry count or replace the index.
- The walkthrough uses Linux and `/dev/tpmrm0`. On Unix, `--device` overrides
  `TPM2SH_DEVICE` or `TPM2CD_DEVICE` for the respective tool. Other Unix systems
  have no default path. Windows defaults to TPM Base Services. `tpm2cd` also
  accepts `--pipe` on Windows, but `tpm2sh pin` does not.
- To use the card, install a virtual PC/SC reader (vpcd) separately. For the
  example below you also need GnuPG with `scdaemon` and Pinentry, and Git
  configured for OpenPGP signing. Neither provisioning nor `--check` needs a
  running reader.

## Provision a signing subkey

Keep the primary Certify key offline as described in the
[kernel maintainer guide]. Boot a trusted offline environment on the target
machine. The importer reads the backup into memory and unlocks the selected
subkey. Import does not invalidate the original. Keep the backup for recovery
if the TPM or its storage parent is lost.

Start with two exports of **one** certificate:

- `card.pgp`: the public certificate from `gpg --export`.
- `/media/backup/subkeys.pgp`: a `gpg --export-secret-subkeys` backup (at
  most 64 KiB). The primary key can be a stub; the selected subkey cannot.

Inspect the public copy and compare the fingerprints with your trusted record:

```sh
gpg --show-keys --with-subkey-fingerprint card.pgp
```

Set `SIGN_FPR` to the 40 hexadecimal digits of the signing-only `[S]` subkey,
without spaces. Both primary key and subkey must be live and unrevoked. Use a
v4 subkey: NIST P-256 or general-purpose RSA (2048, 3072 or 4096 bits,
exponent 65537). Ed25519 and cv25519 subkeys do not work.

### Set the PIN once

This example assumes a persistent P-256 storage parent at `81000001` with
empty authorization and an unused NV index at `01500041`. Check the handles
with `tpm2sh read` and substitute your own throughout. If you need a parent,
use the `ecc-nist-p256:sha256` storage template with `tpm2sh create-primary`
and make it persistent with `tpm2sh evict`. `create-primary` expects a new
parent password by default; `--no-password` selects the empty authorization
assumed here. See [tpm2cd(1)] for the required parent attributes.

Leave `TPM2SH_AUTH` and `TPM2SH_VTPM` unset for `pin`. Enter the owner
authorization in hexadecimal at the terminal, then enter and confirm a PIN
of 8 to 32 printable ASCII characters.

```sh
tpm2sh pin 81000001 01500041
tpm2sh pin --status 81000001 01500041
```

Expect `remaining: 3` and `blocked: no`. For provisioning or unblocking,
you can put `--auth-cmd 'owner:hmac=pass show tpm/owner'` before `pin`
instead of typing the owner authorization. Use `owner:hmac:hex` if the
helper prints hexadecimal instead of text. Omit the helper for `--status`.

### Import and check the key

Choose a new output path: `-O` can replace an existing regular file. For an
encrypted subkey, `import` prompts for the backup passphrase unless you use
`--passphrase-cmd`. The policy needs no separate TPM object password.

For a password-protected parent, add these options:

- Before `import`: `--auth-cmd '81000001:hmac=pass show tpm/parent'`.
- To `tpm2cd` for both `--check` and card startup:
  `--parent-auth-cmd 'pass show tpm/parent'`.

These `pass` examples assume entries that print only the requested password.
The parent helper must work as the account running `tpm2cd`.

```sh
tpm2sh import --loadable --lock --subkey "$SIGN_FPR" \
    --policy 'secret(01500041) and cc(sign)' \
    -I /media/backup/subkeys.pgp -O sign.tpm 81000001
tpm2cd --check --openpgp card.pgp -s sign.tpm
```

`--check` exits with status 0 if the certificate, slot, policy, parent and
PIN index pass validation and the TPM can load and flush the key. It does not
try the PIN or test signing, so it can succeed even when the PIN is blocked.

At import, put `physicalpresence()` between the PIN and command assertions
to require physical presence for a slot. For example:
`secret(01500041) and physicalpresence() and cc(sign)`.
The TPM checks the platform's signal when authorizing the operation, not
during `--check` or PIN verification. The signal does not guarantee a fresh
touch or user consent. Test before deployment: if the platform cannot assert
the signal, the key is unusable. To remove the requirement, reimport the key.

For additional slots, repeat **only the import**, with a different subkey
fingerprint and output file. Keep the same parent and `secret(01500041)`.
Use `cc(sign)` for authentication, `cc(rsadecrypt)` for RSA decryption or
`cc(ecdhzgen)` for P-256 decryption. Check all selected slots together:

```sh
tpm2cd --check --openpgp card.pgp -s sign.tpm -e decrypt.tpm -a auth.tpm
```

Unmount the backup and store it offline. Deploy only `card.pgp` and the
loadable TPMKey files.

## Connect GnuPG and verify a signature

On Linux, follow the [isolated reader] guide to start `tpm2cd.service` and
configure the signing user's dedicated GnuPG home. The supplied unit serves
only `sign.tpm` with empty parent authorization.

If you manage the reader yourself, start an isolated vpcd reader first.
Run the checked `tpm2cd` command without `--check` in the same network
namespace. The daemon connects once; it does not listen for clients or
reconnect after a disconnect. Select the reader as described in [tpm2cd(1)].

For signing and internal authentication, P-256 ECDSA accepts raw digests of
32, 48 or 64 bytes. The card signs the leftmost 32 bytes without rehashing.
RSA accepts only SHA-256 `DigestInfo`.

Use the same `GNUPGHOME` for GnuPG, Git and any agent commands below. For
RSA signing, set `personal-digest-preferences SHA256` in that home's
`gpg.conf`. Import only the public certificate:

```sh
gpg --import card.pgp
gpg --card-status
gpg --list-secret-keys --with-subkey-fingerprint
```

Compare the card's signature key fingerprint with `SIGN_FPR`. The matching
signing subkey should show `ssb>` (on card). Stop if either check fails.

In a disposable repository with a commit, set `SIGN_FPR` again if needed.
The `!` forces GnuPG to use that exact subkey.

```sh
git tag -s -u "${SIGN_FPR}!" -m test card-test
git verify-tag card-test
```

Check for a good signature by the expected key. This tests a real operation;
it does not establish trust in the certificate owner's identity.

## Check retries and recover

If a PIN fails, stop and run `tpm2sh pin --status 81000001 01500041` on the
same TPM. Read both fields: the query can succeed even when blocked. It does
not consume a try. Successful verification before lockout resets the count.
Three consecutive failures block **all** slots, even across daemon restarts.

With owner authorization, `tpm2sh pin --unblock 81000001 01500041` restores
three tries without changing the PIN. It can also finish initialization if
provisioning stopped after defining the matching index but before writing
its counter. It does not recover a forgotten PIN. If the parent or index no
longer matches, check the selected TPM and handles before reimporting.

## Repeat a decryption or SSH authentication

Signing has its own one-use verification. Decryption and authentication
share another. The first corresponding operation consumes verification even
if it fails. Unused verification expires after 30 seconds or on card reset.

GnuPG 2.4.7 can remember verification after the card has consumed it. Before
the next decryption or SSH authentication in that case, run this in the same
GnuPG home and check for `OK`:

```sh
gpg-connect-agent 'scd passwd --clear OPENPGP.2' /bye
```

This clears verification, not the PIN or retry count. For SSH, compare the
card's authentication fingerprint before exporting its public key. Protect
the agent socket and revoke access on the SSH server when retiring the key.

## OpenPGP request path

With OpenPGP selected, `GET CHALLENGE` returns 1 to 255 random bytes from
the TPM. Specify the byte count in a short or extended `Le`. The command
requires no PIN and leaves PIN verification unchanged. On failure, the card
returns no partial challenge. Do not treat the bytes as confidential: the TPM
request uses no binding or response encryption, and the reader protocol
carries the bytes in cleartext.

```mermaid
flowchart TB
    accTitle: OpenPGP requests through tpm2cd
    accDescr: GnuPG reaches TPM-backed keys through pcscd, vpcd and tpm2cd.
    gpg["GnuPG / gpg-agent"]
    scd["scdaemon"]
    reader["pcscd / vpcd"]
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

    gpg --> scd -->|PC/SC| reader
    reader -->|OpenPGP APDUs over loopback| serve
    device --> tpm
```

[tpm2cd(1)]: man/man1/tpm2cd.1
[release packages]: https://github.com/puavo-org/tpm2-library/releases
[build from source]: https://github.com/puavo-org/tpm2-library#build
[kernel maintainer guide]:
  https://docs.kernel.org/process/maintainer-pgp-guide.html
[isolated reader]:
  https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2cd/systemd
