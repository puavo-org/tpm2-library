# Finineon Technologies OY GOATIP LSB 9672

Run a software TPM with [profile.kdl](profile.kdl). This fictional device
models a subset of the Infineon OPTIGA TPM SLB 9672, not a hardware
capability dump. It has 24 PCRs in each of two banks, SHA-1 and SHA-256.
It enables SHA-384 as a hash but does not allocate SHA-384 PCRs.

**Test only:** the signing key `test-ca.key` is public. Anyone can issue
certificates under this root. Never install it in a production trust store.
The server stores unencrypted hierarchy keys in `tpm.state`. Keep its
directory and backups private.

## Start a new TPM

Run the commands from this directory with `tpm2sh` on `PATH`. Pick **one**
endpoint below. On first start, `--ca-cert` and `--ca-key` provision an
RSA-2048 and a P-256 endorsement key (EK) certificate. Omit both options to
create a TPM without EK certificates. You cannot provision existing state.

### Linux or macOS: connect QEMU

In the first terminal, create a private directory with a short path. Keep
the printed path for the next terminal and for subsequent starts.

```sh
lab=$(mktemp -d /tmp/finineon.XXXXXXXX) && printf '%s\n' "$lab" &&
tpm2sh serve --state "$lab/state" --socket "$lab/tpm.sock" \
    --ca-cert ca/roots/finineon.pem --ca-key test-ca.key profile.kdl
```

With the default logging, wait for `listening on` before starting QEMU.
On macOS, `File name too long` refers to the absolute socket path even
when you pass a relative path. Keep the socket in a short, owner-only
directory like the one above.

In another terminal, set `lab` to the printed path. For example, to check
the connection on an AArch64 `virt` machine without booting a guest, run:

```sh
: "${lab:?Set lab to the printed directory}"
qemu-system-aarch64 -machine virt -nodefaults -display none -S \
    -chardev socket,id=chrtpm,path="$lab/tpm.sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis-device,tpmdev=tpm0 -monitor stdio
```

At the QEMU monitor, enter `info tpm` to inspect the backend, then `quit`.
The server accepts one connection, removes the socket and exits on
disconnect. For a boot test, add the `-chardev`, `-tpmdev` and `-device`
options to your guest command, choosing a TPM device for its machine type.
Run `tpm2sh` **inside** the guest, not against the host control socket.
Use `serve --startup-clear` only if firmware skips TPM startup.

### Linux: create a local device

This alternative requires the `tpm_vtpm_proxy` driver, access to `/dev/vtpmx`
and `CAP_SYS_ADMIN`. In a shell with those permissions, run:

```sh
lab=$(mktemp -d /tmp/finineon.XXXXXXXX) && printf '%s\n' "$lab" &&
tpm2sh serve --state "$lab/state" --vtpm-proxy \
    --ca-cert ca/roots/finineon.pem --ca-key test-ca.key profile.kdl
```

The server prints `/dev/tpmN`. Wait for `/dev/tpmrmN` with the same number
to appear. In another terminal, select **that** device to avoid using the
host TPM. For example, if the server printed `/dev/tpm1`:

```sh
export TPM2SH_DEVICE=/dev/tpmrm1
tpm2sh read 01c00002
tpm2sh read 01c0000a
```

### Windows: create a local pipe

Choose a new state directory on a volume with persistent ACLs, such as
NTFS. From PowerShell, run:

```powershell
tpm2sh serve --state .\lab-state --pipe finineon `
    --ca-cert ca\roots\finineon.pem --ca-key test-ca.key profile.kdl
```

In another PowerShell window under the same account, put `--pipe` **before**
the command to connect to the server instead of TPM Base Services:

```powershell
tpm2sh --pipe finineon read 01c00002
tpm2sh --pipe finineon read 01c0000a
```

## Check the result and restart

On a provisioned TPM, `read 01c00002` prints the RSA certificate and
`read 01c0000a` prints the ECC certificate, both in PEM format. In a Linux
guest, run the two `read` commands without the host's device override.
For a test verifier, `challenge --ca ./ca --offline` selects the bundled
root and CRL. The [attestation example](../attestation) also requires a
matching firmware event log and a trusted baseline; the profile alone
does not supply either.

Stop a foreground server with Ctrl-C. Reuse its profile and state directory
**without** the CA options. For example, in the first QEMU terminal:

```sh
: "${lab:?Set lab to the original directory}"
tpm2sh serve --state "$lab/state" --socket "$lab/tpm.sock" profile.kdl
```

Persistent objects and the EK certificates survive a restart, but saved
transient contexts do not. Use a fresh state directory to change the
profile or start with a new TPM identity. The `/tmp` examples are for
short-lived tests. Use a private, persistent path for `--state` if you
need to keep the TPM across host reboots. See `serve` in [tpm2sh(1)].

[tpm2sh(1)]: ../../man/man1/tpm2sh.1
