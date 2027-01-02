# Isolated virtual reader on Linux

Use these system units to give one local signing account access to a
[provisioned signing subkey]. The supplied `tpm2cd.service` runs only the
OpenPGP card with `--openpgp /etc/tpm2cd/card.pgp` and
`--sign /etc/tpm2cd/sign.tpm`. It uses `/dev/tpmrm0` and empty storage
parent authorization. Run the [provisioning check][tpm2cd(1)] before
setting up the reader.

## What the units isolate

`tpm2cd` connects to vpcd at `127.0.0.1:35963`, but vpcd can listen on all
IPv4 interfaces. The units put `tpm2cd` and a separate `pcscd` with the vpcd
driver in a network namespace with only loopback up. The reader protocol
carries PINs and decrypted data in cleartext. Do not run a second instance
of vpcd on the host network.

The signing user's `scdaemon` stays outside the namespace. The supplied
wrapper sets `PCSCLITE_CSOCK_NAME=/run/tpm2cd/pcscd.comm` and runs the real
`scdaemon`. The private `pcscd` runs with `--disable-polkit`; the mode `0600`
Unix socket controls ordinary user access. Trust root, the reader, the card
service and processes running as the signing user. A separate GnuPG home
does not isolate processes with the same user ID.

## Check the host

- Use Linux with systemd system services, network namespace support and
  `iproute2`. The helper expects `/usr/sbin/ip` and `/usr/bin/ss`.
- Install PC/SC Lite with socket activation, the vpcd driver and GnuPG with
  `scdaemon` and Pinentry. Check the paths in the supplied files against
  your distribution: `/usr/sbin/pcscd`, `/usr/lib/gnupg/scdaemon` and the
  Debian driver path `/usr/lib/pcsc/drivers/serial/libifdvpcd.so`.
- Keep vpcd out of the host's `/etc/reader.conf.d`. If the driver installed
  a reader entry there, remove that entry and restart the host's `pcscd` if
  running. Leave physical readers configured on the host. Check again after
  driver upgrades.
- Create a dedicated `tpm2cd` system user. The service adds `tss` as a
  supplementary group. Check that the group exists and grants read/write
  access to `/dev/tpmrm0`. Do not grant the signing user direct TPM access
  just to use the reader.

## Install the service

Install the following as root. The workspace's default `make install`
installs the tools and manuals, not these units, scripts or card files.

| File | Destination directory |
| --- | --- |
| `tpm2cd` executable | `/usr/local/bin/` |
| `tpm2cd-netns`, `tpm2cd-scdaemon` | `/usr/local/libexec/` |
| `*.service`, `tpm2cd-pcscd.socket` | `/etc/systemd/system/` |
| `vpcd.conf` | `/etc/tpm2cd/readers/` |
| `card.pgp`, `sign.tpm` | `/etc/tpm2cd/` |

Install **both** scripts as executables (mode `0755`). Keep programs, units,
configuration and the public certificate root-owned. The service user needs
to read `card.pgp`; the dynamic user running the private `pcscd` needs to
read `readers/vpcd.conf`. Allow directory traversal accordingly. Set
`sign.tpm` to mode `0600`, owned by `tpm2cd`. Never install the backup.

The socket ships with `SocketUser=root`. Set the intended login in
`/etc/systemd/system/tpm2cd-pcscd.socket.d/override.conf`, replacing `alice`:

```ini
[Socket]
SocketUser=alice
```

For other slots or a protected parent, override `ExecStart=` in a
`tpm2cd.service` drop-in. Clear the old value with an empty `ExecStart=`
first. Use absolute paths and the same slot and parent options as your
successful `--check`, but omit `--check` itself. Keep `--vpcd-port` at its
default of 35963: the reader configuration and both readiness checks use it.

Keep credentials out of the unit. A parent helper runs as `tpm2cd` in the
private namespace, with `GNUPGHOME` set to `/run/tpm2cd-gnupg`, not the
signing user's home. Do not rely on an interactive login or an external
network connection.

## Start and check the reader

Reload the system manager after installing or changing units. Start and stop
the stack through `tpm2cd.service`, not the individual dependencies. If you
change `SocketUser=` later, stop the stack first so the socket is recreated.

```sh
systemctl daemon-reload
systemctl start tpm2cd.service
systemctl status tpm2cd.service tpm2cd-pcscd.service tpm2cd-pcscd.socket
```

Check that both services are running and the socket is listening. Verify
that `/run/tpm2cd/pcscd.comm` belongs to the signing user and has mode `0600`.

The namespace unit creates `/run/netns/tpm2cd` and brings up loopback. The
card unit waits for an IPv4 listener on port 35963 before starting the daemon
and an established connection to that port afterward. These checks use `ss`
without connecting to a card slot. They do not test PC/SC access, PIN
verification or signing.

## Route GnuPG to the private socket

As the signing user, set `GNUPGHOME` to a dedicated directory you own with
mode `0700`. Put each setting in the named file there. Do not use the
service's runtime directory.

`gpg-agent.conf`:

```text
scdaemon-program /usr/local/libexec/tpm2cd-scdaemon
```

`scdaemon.conf` for the first default virtual slot:

```text
disable-ccid
pcsc-shared
reader-port Virtual PCD 00 00
```

Use the actual PC/SC reader name if it differs. `disable-ccid` directs
`scdaemon` to PC/SC. `pcsc-shared` permits shared access; avoid competing
clients because `scdaemon` caches card state.

`gpg.conf` for RSA signing only:

```text
personal-digest-preferences SHA256
```

Restart that home's agent and `scdaemon`. Follow the [GnuPG verification]
steps to import only the public certificate, compare the card fingerprint
and verify a test signature. Use this same home for Git.

## If startup or card detection fails

- **Startup timeout:** The card unit has a 15-second start timeout. Check
  the journal for `tpm2cd-netns.service`, `tpm2cd-pcscd.service` and
  `tpm2cd.service`. Check the namespace, driver path, port and service account
  permissions. Do not move the listener onto the host network to debug it.
- **No card or the wrong reader:** Check the socket owner, `GNUPGHOME`,
  wrapper path and reader name. Restart the dedicated agent after changes.
  The host's default PC/SC socket does not lead to this reader.
- **Reader disconnected:** The daemon exits and the unit has no automatic
  restart. After correcting the cause, restart `tpm2cd.service`. Restart it
  also after replacing the certificate or a TPMKey; files are read at startup.
- **PIN rejected:** Stop and [check remaining tries]. Restarting the stack
  cannot unblock the PIN.

[provisioned signing subkey]: ../README.md#provision-a-signing-subkey
[tpm2cd(1)]: ../man/man1/tpm2cd.1
[GnuPG verification]: ../README.md#connect-gnupg-and-verify-a-signature
[check remaining tries]: ../README.md#check-retries-and-recover
