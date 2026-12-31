# tpm2-policy-language

`tpm2-policy-language` compiles a TPM 2.0 authorization policy on the host.
Use the digest as the object's `authPolicy` at creation time. Later, replay
the required commands in a policy session with the same hash algorithm.
The compiler neither reads the TPM nor authorizes the operation.

## Compile a policy

For `pcr(sha256:7) and cc(unseal)`, supply PCR values with
`TpmPolicyContext::builder().with_pcr_bank(...)`. The highest configured
index across all banks determines the selection width. For an offline target,
specify the PCR count and supply the expected digest in the expression:

```rust
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::data::TpmAlgId;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let context = TpmPolicyContext::offline(24);
    let expected = std::env::var("PCR_DIGEST")?;
    let text = format!("pcr(sha256:7:{expected}) and cc(unseal)");
    let expr = TpmPolicyExpression::parse(&text, &context)?;
    let policy = expr.compile(TpmAlgId::Sha256, &context)?;
    println!("{} commands", policy.commands().len());
    Ok(())
}
```

Here `PCR_DIGEST` is the 64-digit hexadecimal SHA-256 hash of PCR 7's binary
value, not the value itself. With multiple banks, concatenate the selected
values in bank order and ascending index order within each bank, then hash
with the session algorithm.

## Replay one alternative

```text
(pcr(sha256:7) or pcr(sha256:11)) and cc(unseal)
```

`and` binds more tightly than `or`. The compiler allows one group of two to
eight PCR-only alternatives. Only PCR assertions may precede the group.
`into_parts()` returns all command paths and the digest. For this example
the stream is `PCR 7, OR, PCR 11, OR, CommandCode`. Run one matching PCR
command, its `PolicyOR` and the common `PolicyCommandCode`, not both paths.

For `secret(81000001)`, provide the object's Name with `with_name` before
compiling and supply the authorization when replaying `PolicySecret`.

## Select a backend

The default backend is `openssl`. Disable default features before selecting
`aws-lc` or `aws-lc-fips` across the TPM crates in your application.

[API documentation](https://docs.rs/tpm2-policy-language)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
