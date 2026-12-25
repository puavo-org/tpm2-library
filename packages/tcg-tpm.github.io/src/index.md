---
layout: home.njk
title: TCG TPM
description: Defining Trusted Computing Group's (TCG) specifications in software.
---

Rust libraries and tools for the Trusted Platform Module (TPM) 2.0 on Linux, macOS and Windows. The crates implement TPM commands, sessions, policies, keys and transports without a dependency on a TPM software stack.

## Tools

<div class="tool-list">

- **tpm2sh** — Manage TPM keys, seal data, verify attestations, or serve a software TPM. [Manual](tpm2sh.1.html) · [Installation and examples]({{ repo }}/tree/main/packages/tpm2sh)
- **tpm2cd** — Present TPM-backed keys to GnuPG as a read-only OpenPGP card. [Manual](tpm2cd.1.html) · [Requirements and setup]({{ repo }}/tree/main/packages/tpm2cd)

</div>

## Libraries

<div class="library-list">

- **tpm2-protocol** — Wire types and framing
- **tpm2-device** — Transports, commands and sessions
- **tpm2-service** — Command dispatch and host reset
- **tpm2-crypto** — Names, hashes, HMACs and key derivation
- **tpm2-policy-language** — Policy compiler
- **tpm2-tpmkey** — PEM and DER TPMKey files
- **tpm2-vtpm** — Saved object contexts
- **tpm2_cli** — Shared application support

</div>

[Read the source]({{ repo }}) · [Build from source]({{ repo }}#build) · [View release packages]({{ repo }}/releases)
