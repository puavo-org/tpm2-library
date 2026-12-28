# tpm2cd

[tpm2cd(1)] presents TPM-backed OpenPGP subkeys as a read-only card. It
requires a TPM, GnuPG and a virtual PC/SC reader. The reader driver is not
bundled.

On shared Linux hosts, use the [isolated reader][reader].

## OpenPGP request path

`tpm2cd` connects to `vpcd` over loopback. Private-key operations go to the
TPM; the daemon does not expose a FIDO2 transport.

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
    reader -->|OpenPGP APDUs| serve
    device --> tpm
```

[tpm2cd(1)]: man/man1/tpm2cd.1
[reader]:
  https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2cd/systemd
