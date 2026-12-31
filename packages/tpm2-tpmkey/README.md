# tpm2-tpmkey

`tpm2-tpmkey` reads and writes ASN.1 [TPMKey] files without opening a TPM.
It preserves the parent handle, TPM blobs and policy commands. Parsing a key
file does not load the object or prove that its policy can be satisfied.

## Read a key

Use `TpmKeyFile::from_bytes` for the PEM or binary input accepted by
`tpm2sh load`. Use `from_pem` for a `TSS2 PRIVATE KEY` block or `from_der`
for exactly one BER or DER value. Bound the input before parsing: the tools
use `MAX_KEY_FILE_SIZE` (64 KiB), but the decoders do not enforce it.

```rust
use tpm2_tpmkey::{TpmKeyError, TpmKeyFile};

fn describe(bytes: &[u8]) -> Result<(), TpmKeyError> {
    let key = TpmKeyFile::from_bytes(bytes)?;
    println!("{:?}, parent {:08x}", key.kind(), key.parent());
    Ok(())
}
```

`public()` and `private()` include their two-byte TPM size prefixes.
`public_alg()` identifies the object type, not the Name hash algorithm.

## Build and write a key

`TpmKeyFile::from_parts` takes a `TpmKeyType`, a parent handle, the typed
public and private areas and an optional encrypted seed. Choose the type
according to how the object will be used:

- `Loadable` has no seed. Load the object under its parent.
- `Importable` requires a seed. Import the duplicate, then load the result.
- `SealedData` requires a keyed-hash object. Import it first if a seed is
  present, then load it and authorize `TPM2_Unseal`.

Use `with_policy` for the main command list and `with_auth_policy` for the
optional paths. These are replay instructions, not the digest in the public
area. A `TpmKeyPolicyCommand` stores a command code and a file-format body,
not a complete TPM frame. Keep the order of paths and commands intact.

`to_der()` returns binary DER; `to_pem()` returns a PEM string. Neither
method writes a file. See the [bundled format draft] for the ASN.1 fields.

[API documentation](https://docs.rs/tpm2-tpmkey)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[TPMKey]: https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.html
[bundled format draft]: doc/draft-bottomley-tpm2-keys.txt
