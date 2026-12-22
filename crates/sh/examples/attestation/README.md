# Remote attestation with `tpm2sh`

[client.sh](client.sh) runs on Linux with a TPM that has an RSA endorsement
key (EK) certificate and a readable firmware event log. [server.sh](server.sh)
verifies one client and needs no local TPM. Both require Bash, `tpm2sh`,
`socat`, and GNU `realpath` and `base64` on `PATH`. The server also needs
the `openssl` command.

**Test only:** The scripts use unauthenticated, unencrypted TCP. Keep the
connection on loopback or an isolated test network, or carry it over an
authenticated encrypted channel such as SSH or TLS.

## Run the example

1. On the verifier, prepare the EK certificate trust store as described
   under `challenge` in [tpm2sh(1)]. The server runs
   `challenge --offline`, so provide the trusted roots, any intermediate
   certificates, and current revocation lists locally.
2. During a trusted boot of the client configuration, record the baseline
   with `tpm2sh read --pcrs sha256:0,2,7 -O baseline.txt`. Transfer it to the
   verifier over an authenticated channel.
3. From this directory on the verifier, run
   `bash server.sh CA_DIR baseline.txt [LISTEN_ADDRESS [PORT]]`, replacing
   `CA_DIR` with the trust store path. It defaults to `127.0.0.1:23230`.
4. From this directory on the client, run
   `bash client.sh [SERVER_ADDRESS [PORT [EVENT_LOG]]]`. The client defaults
   to `127.0.0.1:23230` and reads the firmware event log from
   `/sys/kernel/security/tpm0/binary_bios_measurements` unless overridden.

Without hardware, use the [Finineon example](../finineon) to provision a
software TPM for a QEMU guest. It also shows an offline check in the guest.

## Attestation sequence

```mermaid
sequenceDiagram
    participant C as Client (with TPM)
    participant S as Verifier (no TPM)
    C->>C: Create and load attestation key (AK) under the EK
    C->>S: Enrollment bundle (enrollment.pem)
    S->>S: Validate the EK certificate and keep state (challenge --offline)
    S->>C: Credential challenge (challenge.bin)
    C->>C: Recover the credential using the TPM (activate)
    C->>S: Activation response
    S->>S: Check the response and record the AK (enroll)
    S->>C: Fresh nonce and PCR selection (SHA-256 PCRs 0, 2, 7)
    C->>C: Sign a quote with the AK (quote)
    C->>S: Signed quote (quote.bin)
    C->>S: Firmware event log (boot.log)
    S->>S: Check the quote, event log, and trusted baseline (verify)
    S->>C: OK or REJECT
```

Enrollment binds the AK to the certified TPM. The quote binds the measured
PCRs to the verifier's fresh nonce. The verifier sends `REJECT` and ends
the exchange if `challenge`, `enroll`, or `verify` fails.

[tpm2sh(1)]: ../../../../man/man1/tpm2sh.1
