# Isolated virtual reader

These units run `tpm2cd` and a dedicated PC/SC reader in a loopback-only
network namespace on Linux. The signing user owns the `0600` socket at
`/run/tpm2cd/pcscd.comm`. The PIN travels in cleartext inside the namespace;
trust root and the dedicated reader.

## Deployment

The units require systemd, `iproute2`, GnuPG, `pcscd` and the vpcd driver.
`vpcd.conf` uses the Debian driver path. Remove the host's vpcd entry from
`/etc/reader.conf.d` and restart the host's `pcscd` if it is running. Leave
physical reader entries in place. Do not expose vpcd on the host network.

| Files | Install in |
| --- | --- |
| `tpm2cd` | `/usr/local/bin/` |
| `tpm2cd-netns`, `tpm2cd-scdaemon` (executable) | `/usr/local/libexec/` |
| `*.service`, `*.socket` | `/etc/systemd/system/` |
| `vpcd.conf` | `/etc/tpm2cd/readers/` |
| `card.pgp`, `sign.tpm` | `/etc/tpm2cd/` |

Create the `tpm2cd` system user. The service uses group `tss` for access to
`/dev/tpmrm0`. Set `sign.tpm` to mode `0600`, owned by `tpm2cd`. Override
`SocketUser=` in `tpm2cd-pcscd.socket` with the signing user's login. Start
and stop the stack through `tpm2cd.service`.

In the signing user's `0700` GnuPG home, set `scdaemon-program` in
`gpg-agent.conf` to `/usr/local/libexec/tpm2cd-scdaemon`. Select the virtual
reader as described in [tpm2cd(1)], restart that home's agent and import
only the public certificate.

[tpm2cd(1)]: ../man/man1/tpm2cd.1
