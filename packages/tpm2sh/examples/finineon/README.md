# Finineon Technologies OY GOATIP LSB 9672

[profile.kdl](profile.kdl) is a software TPM profile for `tpm2sh serve`.
It models a subset of the Infineon OPTIGA TPM SLB 9672, not a hardware
capability dump. Provisioning can issue RSA-2048 and P-256 EK certificates.

The CA in `ca/` is for testing only. Its signing key `test-ca.key` is
public; anyone can issue EK certificates under this root. Keep the root
out of production trust stores.

See `serve` in [tpm2sh(1)] for profile and provisioning options.

[tpm2sh(1)]: ../../man/man1/tpm2sh.1
