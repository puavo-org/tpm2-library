# tpm2-crypto

`tpm2-crypto` computes TPM 2.0 Names, digests, HMACs and derived keys on the
host. It works with the public areas and algorithm identifiers from
[`tpm2-protocol`](https://docs.rs/tpm2-protocol) without opening a TPM.

## Identify an object

Import `TpmPublicArea` and call `name()` on a `TpmtPublic` or `TpmsNvPublic`.
For a `Tpm2bPublic`, use `public.inner.name()`. The Name includes the two-byte
algorithm identifier but the hash excludes the outer size field. Use the
public area returned by the TPM, not the creation template: the generated
public key contributes to the Name.

`TpmPublicTemplate` parses algorithm strings. For example,
`"rsa-2048:sha256".parse::<TpmPublicTemplate>()?` selects restricted decrypt
usage. An explicit `:null` suffix selects unrestricted sign and decrypt
usage instead.

For an existing DER private key, import `TpmExternalKey` and call
`TpmRsaExternalKey::from_der` or `TpmEccExternalKey::from_der` to separate
the public and sensitive components. A curve identifier in `TpmEllipticCurve`
does not guarantee that the selected backend supports that curve.

## Choose a digest interface

`TpmHash` hashes the supplied slices in order without inserting separators.
Use `digest_tpm2b` for a TPM field, `digest_into` for a caller buffer or
`hasher` when input arrives in pieces:

```rust
use tpm2_crypto::{TpmCryptoError, TpmHash};

fn main() -> Result<(), TpmCryptoError> {
    let mut hash = TpmHash::Sha256.hasher()?;
    hash.update(b"a")?;
    hash.update(b"bc")?;
    let digest = hash.finish()?;
    println!("{} bytes", digest.as_ref().len());
    Ok(())
}
```

`hmac_verify` expects the full tag. `kdfa_into` and `kdfe_into` take a size
in bits and return a byte count. For example, 256 bits require 32 bytes.
Use a fixed-output hash for HMAC, KDFa and RSA-OAEP; these reject SHAKE.

## Select a backend

The default is `openssl`. To use `aws-lc` or `aws-lc-fips`, disable default
features and select the same backend in all dependent TPM crates. The build
rejects zero or multiple backends. `TpmHash::Sm3_256` is OpenSSL-only.

[API documentation](https://docs.rs/tpm2-crypto)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
