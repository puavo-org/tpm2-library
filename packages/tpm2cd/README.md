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

## Authenticate to SSH on Linux

Give automation a dedicated SSH identity instead of access to your personal
YubiKey. Use a public OpenPGP certificate with a version 4 P-256 ECDSA
subkey marked for authentication only (`[A]`) and a matching loadable
TPMKey. Use `ecc-nist-p256:sha256:ecdsa` with the PEM import in
[Prepare the subkeys](#prepare-the-subkeys); the OpenPGP `--subkey` import
accepts only signing subkeys.

Start a private virtual reader, then run `tpm2cd` with the authentication
key only:

```sh
tpm2cd ssh-card.pgp --authenticate auth.tpm
```

On a shared host, use the [isolated reader setup][reader]. Substitute the
SSH certificate, authentication key and `--authenticate` in its signing
example and let systemd start the daemon.

In another terminal, create a private GnuPG home and enable SSH support
for older GnuPG versions. If setup fails, stop; do not use your default home:

```sh
GNUPGHOME=$(mktemp -d) && export GNUPGHOME &&
    printf '%s\n' enable-ssh-support > "$GNUPGHOME/gpg-agent.conf"
```

Use the `scdaemon.conf` settings from [Use the card](#use-the-card) to select
the virtual reader, not your personal token. For the isolated reader, also
add its `scdaemon-program` setting to `gpg-agent.conf`. Import only the
public certificate and check the card:

```sh
gpg --import ssh-card.pgp
gpg --card-status
```

Continue only if the card shows the expected `Authentication key`
fingerprint. Set `AUTH_FPR` to that full fingerprint without spaces and
export only that subkey's public SSH key:

```sh
gpg --export-ssh-key "${AUTH_FPR}!" > "$GNUPGHOME/auth.pub"
agent_sock=$(gpgconf --list-dirs agent-ssh-socket)
```

On an SSH server you own, add only the key in `auth.pub` to `authorized_keys`
for a dedicated, minimally privileged test account. Prefix the key line with
`restrict,expiry-time="YYYYMMDDHHMMSSZ"`, using a short UTC deadline. Add
`command="…"` if the workflow permits a forced command. Verify the server's
host key through a trusted channel and record it in `known_hosts` before
connecting.

If pinentry needs the current terminal, set and export `GPG_TTY=$(tty)` and
run `gpg-connect-agent updatestartuptty /bye` in this `GNUPGHOME`. Run SSH
with the dedicated socket and public identity file. This command ignores
existing SSH configuration and leaves `SSH_AUTH_SOCK` unchanged:

```sh
ssh -F /dev/null -o IdentityAgent="$agent_sock" -i "$GNUPGHOME/auth.pub" \
    -o IdentitiesOnly=yes -o ForwardAgent=no -o StrictHostKeyChecking=yes \
    -o PreferredAuthentications=publickey ssh-test@ssh.example.com true
```

Anyone who can reach the agent socket can request signatures, and a cached
PIN can let them sign without another prompt. A separate `GNUPGHOME` does
not isolate processes running as your user. Use a separate OS user or a
sandbox, and do not share or forward your personal agent socket.

To revoke access, remove the public key from the server's `authorized_keys`
and end any existing sessions. Stop the dedicated agent and `tpm2cd` when
finished. Deleting the local TPMKey does not revoke SSH access.

[tpm2cd(1)]: man/man1/tpm2cd.1
[shell]: https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2sh
[reader]:
  https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2cd/systemd
