# Verify one measured boot

[client.sh](client.sh) enrolls a new attestation key (AK) and sends a signed
quote and firmware event log. [server.sh](server.sh) checks them against
PCRs 0, 2 and 7 in the SHA-256 bank. The verifier needs no TPM. Start with
two terminals on the same Linux test machine, both in this directory.

**Test only:** the TCP connection has no authentication or encryption.
Keep it on loopback, an isolated test network or inside an authenticated,
encrypted tunnel. The activation response and event log travel over this
connection. Base64 framing does not protect them.

## Check the prerequisites

Both sides need Bash, `tpm2sh`, `socat` and GNU coreutils (including
`realpath` and `base64`). Keep [framing.sh](framing.sh) beside the scripts.
The verifier also needs `openssl` to generate a fresh 32-byte nonce.

Use a Linux client with an RSA-2048 endorsement key (EK) certificate at
NV index `01c00002`, P-256 ECDSA support and a readable PC Client Spec ID
Event03 log for the same TPM. For this test use a TPM with an empty
endorsement hierarchy authorization. Check the default inputs:

```sh
tpm2sh read 01c00002
test -r /sys/kernel/security/tpm0/binary_bios_measurements
```

Expect a PEM certificate and a successful `test`. Reading the certificate
does not authenticate it. If you set `TPM2SH_DEVICE`, use an **absolute**
path: the client changes directory and sets its own `TPM2SH_VTPM` cache.
For a different TPM, also select its corresponding event log below.

## Prepare the verifier's inputs

1. Create a CA directory, here `./ca`. Install independently trusted
   manufacturer roots in `ca/roots/`, any required intermediates in
   `ca/issuers/` and current, signed certificate revocation lists in
   `ca/crls/`. Use PEM bundles or one DER object per file. The server runs
   `challenge --offline`: it cannot download missing issuers or query OCSP.
   Cover the EK certificate and every intermediate with a CRL. The
   [Finineon test CA](../finineon) is not a hardware trust anchor.
2. During a **known-good boot** of the client, capture the exact selection
   the verifier requests. Choose a new output file:

   ```sh
   tpm2sh read --pcrs sha256:0,2,7 -O baseline.txt
   ```

3. Transfer `baseline.txt` to the verifier over an authenticated channel.
   Protect it and the CA directory from modification by the client. Never
   regenerate a baseline from an unverified boot to resolve a mismatch.

## Run the exchange

In the verifier terminal, start the listener first:

```sh
./server.sh ./ca ./baseline.txt
```

In the client terminal, connect to it:

```sh
./client.sh
```

Both default to `127.0.0.1` and port `23230`. To change them, use
`./server.sh CA_DIR BASELINE [ADDRESS [PORT]]` and
`./client.sh [ADDRESS [PORT [EVENT_LOG]]]`. The server binds to its local
address; the client connects to that address. Supply both address and port
to override the default log path.

On success both scripts print `Attestation accepted` to standard error.
The server handles one connection. Restart it before trying again. The
scripts use temporary directories and do not retain the enrolled AK for
later checks.

If the client reports rejection, check the verifier's diagnostic. A missing
issuer or lack of a current CRL stops enrollment. A PCR mismatch can mean
the boot state changed. A replay mismatch can also mean the log is
incomplete or belongs to another TPM. The log must cover every extension of
the selected PCRs through the quote and fit in 16 MiB. See `challenge` and
`verify` in [tpm2sh(1)] for details of these checks and their limits.

## Message flow

```mermaid
sequenceDiagram
    accTitle: Remote attestation messages
    accDescr: The verifier checks key activation before verifying a quote.
    participant client as Client (with TPM)
    participant verifier as Verifier (no TPM)

    client->>verifier: AK public area and EK certificate
    verifier->>client: Credential challenge
    client->>verifier: Activation response
    verifier->>client: Nonce and PCR selection
    client->>verifier: Signed quote
    client->>verifier: Firmware event log
    verifier->>verifier: Check quote, event log and trusted baseline
    verifier->>client: OK or REJECT
```

[tpm2sh(1)]: ../../man/man1/tpm2sh.1
