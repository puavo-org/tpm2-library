# tpm2-policy-language

`tpm2-policy-language` compiles TPM 2.0 policy expressions such as
`pcr(sha256:7) and cc(unseal)` into an `authPolicy` digest and the policy
session commands that satisfy it.

[API documentation](https://docs.rs/tpm2-policy-language)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
