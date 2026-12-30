# tpm2cd

[tpm2cd(1)] presents TPM-backed OpenPGP subkeys as a read-only card. It
requires a TPM and a virtual PC/SC reader. The reader driver is not bundled.

Use the default OpenSSL backend. AWS-LC and AWS-LC-FIPS builds omit
`tpm2cd` and build `tpm2sh` without OpenPGP import.

The reader protocol carries PINs and decrypted data in cleartext. On Linux,
use the [isolated reader][reader].

## OpenPGP request path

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
    reader -->|OpenPGP APDUs over loopback| serve
    device --> tpm
```

[tpm2cd(1)]: man/man1/tpm2cd.1
[reader]:
  https://github.com/puavo-org/tpm2-library/tree/main/packages/tpm2cd/systemd
