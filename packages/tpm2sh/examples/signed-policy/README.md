# Approve a new boot state

A boot update can change a platform configuration register (PCR). If a
sealed object requires the old value, the TPM will refuse to unseal it.
With a signed policy, the signer can approve another value without access
to the TPM or the sealed data in plaintext.

This example uses PCR 7 in the SHA-256 bank to illustrate the mechanism.
Choose PCRs that actually measure the components you want to check. A
change to a kernel image, for example, need not change PCR 7.

## Seal test data

Use a disposable TPM with an empty owner authorization, 24 PCRs per bank
and an active SHA-256 bank. Start in an empty directory with `tpm2sh`,
OpenSSL and Python 3 on the path. Set `TPM2SH_DEVICE` if necessary.

For this exercise, generate a test signing key locally. In a deployment,
protect the policy key separately from the machines it authorizes.
Anyone who can use it can approve another PCR state.

```sh
umask 077
openssl ecparam -name prime256v1 -genkey -noout -out policy.pem
tpm2sh read --pcrs sha256:7
tpm2sh seal owner sha256 --data 74657374 \
    --policy 'sha256:policy.pem:pcr(sha256:7)' -O original.tpm
```

The first branch covers the current PCR value. The object trusts the
signer through `TPM2_PolicyAuthorize`. You cannot add that delegation
later to an object sealed directly to a PCR value.

## Sign the next state offline

Set `NEXT_PCR` to the expected PCR 7 value as 64 hexadecimal digits,
without a prefix. Obtain it from an independently verified boot state.
Do not sign a value just because the machine requesting access reports it.

The policy needs the SHA-256 digest of the **binary** PCR value, not
the value itself or a hash of the printed hexadecimal text. The following
commands need the signing key and the original file but no TPM:

```sh
digest=$(python3 -c '
import hashlib, sys
pcr = bytes.fromhex(sys.argv[1])
if len(pcr) != 32:
    sys.exit("expected a SHA-256 PCR value")
print(hashlib.sha256(pcr).hexdigest())
' "$NEXT_PCR") || exit 1

tpm2sh seal owner sha256 --approve original.tpm \
    --policy "sha256:policy.pem:pcr(sha256:7:$digest)" -O updated.tpm
```

Use the original parent, object hash, signer and signer hash. The new
file retains the old branch. Adding an approval does not revoke a previous
approval or invalidate copies of the original file.

## Check the result

On the original TPM in the new boot state, confirm that PCR 7 matches
`NEXT_PCR`. Use a private context directory so that `unseal` can replay
the policy saved by `load`:

```sh
tpm2sh read --pcrs sha256:7
export TPM2SH_VTPM="$PWD/contexts"
handle=$(tpm2sh load owner -I updated.tpm) || exit 1
tpm2sh unseal "$handle"
```

Expect `74657374`. If PCR 7 differs from both approved values, neither
branch matches. Check the bank, selected PCR and composite digest before
issuing another approval.

See [tpm2sh(1)](../../man/man1/tpm2sh.1) for multiple PCRs, common
restrictions and Linux trusted keys.
