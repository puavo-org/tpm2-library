// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

/// TPM 2.0 Library, Part 2: TPM_RC. Work only on wire integers: accepting
/// or rejecting a generated code must not depend on the decoder under test.
pub fn base_code(raw: u32) -> Option<u32> {
    if raw & 0x80 == 0 {
        return matches!(raw, 0 | 0x01e | 0x100..=0x101 | 0x103 | 0x10b | 0x119
            | 0x120..=0x121 | 0x124..=0x128 | 0x12d..=0x131 | 0x142..=0x14c
            | 0x150..=0x156 | 0x901..=0x90a | 0x910..=0x916 | 0x918..=0x91e
            | 0x920..=0x923)
        .then_some(raw);
    }
    if raw > 0xfff || raw & 0x040 != 0 && raw >> 8 == 0 {
        return None;
    }
    let base = 0x80 | (raw & 0x3f);
    matches!(base, 0x81..=0x85 | 0x87..=0x90 | 0x92 | 0x95..=0x98
        | 0x9a..=0x9d | 0x9f..=0xa9 | 0xb0..=0xb1)
    .then_some(base)
}
