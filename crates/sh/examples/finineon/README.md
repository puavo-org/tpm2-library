# Finineon Technologies OY GOATIP LSB 9672

**Test only.** The signing key `test-ca.key` is public. Anyone can issue EK
certificates under this root. Keep it out of production trust stores.
The root and its signed, empty CRL expire on 1 January 2041.

`profile.json` models a subset of the Infineon OPTIGA TPM SLB 9672
(FW16.xx datasheet, revision 1.5, pages 20, 27, 28 and 32). It uses the
manufacturer ID `FNOY`, firmware 16.25 (build `0x4D3E`, uncertified) and
one bank of 24 SHA-256 PCRs. The emulator supports AES-128-CFB, RSA-2048
and NIST P-256. It provisions the RSA-2048 and P-256 EK certificates at
`0x01C00002` and `0x01C0000A`. The chip also ships with RSA-3072 and
P-384 EK certificates and supports PCR bank reallocation.

## Provision the emulator

Run from this directory on the Linux host with a new state directory:

```sh
tpm2sh serve --state "$HOME/.local/state/goatip" \
    -s "${XDG_RUNTIME_DIR:?}/goatip.sock" \
    --ca-cert ca/roots/finineon.pem --ca-key test-ca.key "$(cat profile.json)"
```

On subsequent boots, omit `--ca-cert` and `--ca-key`. Start QEMU in another
terminal with these options:

```sh
-chardev socket,id=chrtpm,path="${XDG_RUNTIME_DIR:?}/goatip.sock" \
-tpmdev emulator,id=tpm0,chardev=chrtpm \
-device tpm-crb,tpmdev=tpm0
```

## Verify a quote offline

Copy `ca/` into a Linux guest with `tpm2sh`, OpenSSL and access to
`/dev/tpmrm0`. Run the following in Bash from the parent of `ca/`.
The guest runs both roles and uses its current PCRs as the baseline.
To test the ECC EK, replace `rsa-2048:sha256` with `ecc-nist-p256:sha256`.

```sh
(
    set -euo pipefail
    umask 077
    export TPM2SH_CA="$PWD/ca"
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    cd "$work"
    export TPM2SH_VTPM="$PWD/cache"
    pcrs=sha256:0,2,7
    tpm2sh read --pcrs "$pcrs" -O baseline.txt
    ek=$(tpm2sh create-primary --ek rsa-2048:sha256)
    tpm2sh create "$ek" ecc-nist-p256:sha256:ecdsa -O ak.tpm \
        --enrollment enrollment.pem
    ak=$(tpm2sh load "$ek" -I ak.tpm)
    tpm2sh challenge enrollment.pem --offline --state pending -O challenge
    tpm2sh activate "$ak" -I challenge | tpm2sh enroll pending -O enrolled.ak
    nonce=$(openssl rand -hex 32)
    tpm2sh quote "$ak" --nonce "$nonce" --pcrs "$pcrs" -O quote.bin
    tpm2sh verify enrolled.ak --nonce "$nonce" --baseline baseline.txt \
        -I quote.bin
)
```
