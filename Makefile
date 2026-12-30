# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
CARGO ?= cargo
CARGO_TARGET_DIR ?= target
CARGO_ZIGBUILD ?= cargo-zigbuild
ZIG ?= zig
GH ?= gh
CONTAINER ?= $(if $(filter Darwin,$(shell uname -s)),container,docker)
PLATFORMS ?=
INSTALL ?= install

.PHONY: all help check ci clippy package release publish update
.PHONY: install uninstall clean

all: ## Build the workspace
	$(CARGO) build

help: ## Show this help
	@awk -F ':[^#]*## ?' '/^[a-z_-]+:[^#]*##/{printf "  make %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

check: ## Build the workspace and lint with clippy
	$(CARGO) build
	$(CARGO) clippy --workspace --all-targets

ci: ## Run local checks (CI_PACKAGE=1 also builds release packages)
	./scripts/ci.sh

clippy: ## Lint with clippy
	$(CARGO) clippy --workspace --all-targets

export CARGO CARGO_ZIGBUILD ZIG CONTAINER PLATFORMS CI_PACKAGE

package: ## Build Linux and Windows packages, plus macOS on Apple Silicon
	./scripts/package.sh

release: ## Validate and sign a local tag (VERSION=X.Y.Z)
	./scripts/release.sh "$$VERSION"

publish: ## Build missing packages and publish verified artifacts to GitHub
	GH="$(GH)" ./scripts/publish.sh "$$VERSION"

update: ## Update Cargo.lock
	$(CARGO) update

install: ## Install tpm2sh, tpm2cd and their manual pages
	$(CARGO) build --release -p tpm2sh -p tpm2cd --target-dir "$(CARGO_TARGET_DIR)"
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)/man1"
	$(INSTALL) -m 755 "$(CARGO_TARGET_DIR)/release/tpm2sh" "$(DESTDIR)$(BINDIR)/tpm2sh"
	$(INSTALL) -m 755 "$(CARGO_TARGET_DIR)/release/tpm2cd" "$(DESTDIR)$(BINDIR)/tpm2cd"
	$(INSTALL) -m 644 packages/tpm2sh/man/man1/tpm2sh.1 \
		packages/tpm2cd/man/man1/tpm2cd.1 "$(DESTDIR)$(MANDIR)/man1/"

uninstall: ## Remove tpm2sh, tpm2cd and their manual pages
	$(RM) "$(DESTDIR)$(BINDIR)/tpm2sh" "$(DESTDIR)$(BINDIR)/tpm2cd"
	$(RM) "$(DESTDIR)$(MANDIR)/man1/tpm2sh.1" "$(DESTDIR)$(MANDIR)/man1/tpm2cd.1"

clean: ## Remove build artifacts
	$(CARGO) clean
