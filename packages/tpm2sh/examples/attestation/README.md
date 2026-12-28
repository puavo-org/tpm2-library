# Remote attestation

[client.sh](client.sh) requires Linux, an RSA EK certificate and a readable
firmware event log. [server.sh](server.sh) verifies one client without a
local TPM. It needs a trusted EK certificate store and an authenticated
baseline from a trusted boot; see `challenge` and `verify` in [tpm2sh(1)].

Both scripts require Bash, `tpm2sh`, `socat`, GNU `realpath` and GNU
`base64`. The verifier also requires `openssl`.

**Test only:** TCP is unauthenticated and unencrypted. Use loopback, an
isolated test network or an authenticated encrypted tunnel.

## Message flow

```mermaid
sequenceDiagram
    accTitle: Remote attestation messages
    accDescr: The verifier checks key activation before verifying a quote.
    participant client as Client (with TPM)
    participant verifier as Verifier (no TPM)

    client->>verifier: Enrollment bundle
    verifier->>client: Credential challenge
    client->>verifier: Activation response
    verifier->>client: Nonce and PCR selection
    client->>verifier: Signed quote
    client->>verifier: Firmware event log
    verifier->>verifier: Check quote, event log, and trusted baseline
    verifier->>client: OK or REJECT
```

[tpm2sh(1)]: ../../man/man1/tpm2sh.1
