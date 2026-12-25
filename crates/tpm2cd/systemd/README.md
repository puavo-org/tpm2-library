# Isolated virtual reader on Debian 13

This opt-in setup uses one `tpm2cd` instance and one signing user. A dedicated
`pcscd` and `tpm2cd` share a loopback-only network namespace. The signing user
reaches the reader over a `0600` Unix socket. The PIN is still cleartext on
private loopback; trust root and the dedicated reader.

## Install

Install `iproute2`, `pcscd`, `vsmartcard-vpcd`, `gpg`, `scdaemon` and
`tpm-udev`. Install `tpm2cd` at `/usr/local/bin/tpm2cd`. If the driver package
installed a `libifdvpcd` entry in `/etc/reader.conf.d`, move that entry out of
the directory and restart the host's `pcscd` if it is running. This removes
the host's virtual reader, not its physical readers. Do not start another
`vpcd` on the host network.

As root, from this directory, install the units and a loadable signing key
provisioned on this TPM. Replace the two source paths below. The `tpm2cd`
system user needs access to `/dev/tpmrm0` through the `tss` group.

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin tpm2cd
install -d -m 0755 /usr/local/libexec /etc/tpm2cd/readers
install -m 0755 tpm2cd-netns tpm2cd-scdaemon /usr/local/libexec/
install -m 0644 *.service *.socket /etc/systemd/system/
install -m 0644 vpcd.conf /etc/tpm2cd/readers/
install -m 0644 /path/to/card.pgp /etc/tpm2cd/card.pgp
install -m 0600 -o tpm2cd /path/to/sign.tpm /etc/tpm2cd/sign.tpm
```

Run `systemctl edit tpm2cd-pcscd.socket` and replace `alice` with the signing
user's login:

```ini
[Socket]
SocketUser=alice
```

Run `systemctl start tpm2cd.service`. Startup waits for the private reader and
for `tpm2cd` to connect to it. Stop or restart the stack with that unit. To
start it at boot, run `systemctl enable tpm2cd.service`.

## Sign

Use a separate `GNUPGHOME` with mode `0700`. Put this in its `gpg-agent.conf`:

```text
scdaemon-program /usr/local/libexec/tpm2cd-scdaemon
```

Use the [`scdaemon.conf` and Git setup](../README.md#use-the-card) for slot
`Virtual PCD 00 00`. Before `gpg --card-status`, run `gpgconf --kill gpg-agent`
in the dedicated home so `scdaemon` starts with the private socket. Import
only the public certificate into this home.

## Check the boundary

The first command must print nothing; the second must list the private
listeners. The socket must show mode `600` and the signing user as owner.

```sh
ss -H -ltn 'sport = :35963 or sport = :35964'
sudo ip netns exec tpm2cd ss -H -ltn 'sport = :35963 or sport = :35964'
stat -c '%a %U %n' /run/tpm2cd/pcscd.comm
```

If the card does not appear, inspect both units without relaxing isolation:

```sh
journalctl -u tpm2cd.service -u tpm2cd-pcscd.service
```
