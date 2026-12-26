# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2025 Opinsys Oy
# Copyright (c) 2024-2025 Jarkko Sakkinen

.PHONY: test

CARGO ?= cargo
TARGET_DIR ?= target

test:
	$(CARGO) test --locked --target-dir "$(TARGET_DIR)" --test message --test return_code
