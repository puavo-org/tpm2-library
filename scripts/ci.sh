#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

CARGO="${CARGO:-cargo}"
IMAGE="${IMAGE:-tpm2-library-linux-test:local}"
protocol_tests=(test -p tpm2-protocol --locked --test message --test return_code)

die() {
	printf '%s\n' "$1" >&2
	exit 1
}

require_command() {
	command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

# Run the Linux checks on macOS hosts.
run_in_container() {
	local CONTAINER=${CONTAINER:-container}
	require_command "$CONTAINER"
	printf '==> %s build %s\n' "$CONTAINER" "$IMAGE"
	"$CONTAINER" build -t "$IMAGE" -f scripts/Containerfile.linux-test scripts
	mkdir -p target/container/registry
	printf '==> %s run %s scripts/ci.sh\n' "$CONTAINER" "$IMAGE"
	"$CONTAINER" run --rm --memory 2G \
		-v "$repo_root:/src" \
		-v "$repo_root/target/container/registry:/usr/local/cargo/registry" \
		-w /src \
		-e CARGO_TARGET_DIR=/src/target/container \
		-e CARGO_BUILD_BUILD_DIR=/src/target/container \
		-e CI_DOC_TARGET_DIR=/tmp/tpm2-ci-doc \
		-e "CI_MSRV=${CI_MSRV:-}" \
		"$IMAGE" ./scripts/ci.sh
}

finish_ci() {
	if [[ ${CI_PACKAGE:-} == 1 ]]; then
		./scripts/package.sh
	fi
	printf 'local CI passed\n'
}

require_command git

repo_root="$(git rev-parse --show-toplevel 2>/dev/null)" \
	|| die "not inside a Git repository"
cd "$repo_root"

case "$(uname -s)" in
	Linux) ;;
	Darwin) run_in_container; finish_ci; exit 0 ;;
	*) die "unsupported host: $(uname -s)" ;;
esac

require_command "$CARGO"
require_command readelf
require_command mandoc

printf '==> README line length\n'
awk 'length > 80 { print FILENAME ":" FNR ": line exceeds 80 columns"; bad = 1 }
	END { exit bad }' README.md packages/*/README.md packages/*/examples/*/README.md

printf '==> cargo build\n'
"$CARGO" build --workspace --locked

printf '==> protocol wire models\n'
"$CARGO" "${protocol_tests[@]}"

printf '==> standalone TPM service without host adapters\n'
"$CARGO" test -p tpm2-service --locked --no-default-features

printf '==> cargo fmt --check\n'
"$CARGO" fmt --check

# A concurrent build can replace tpm2sh before readelf inspects it.
ci_target_dir=${CARGO_TARGET_DIR:-target}
mkdir -p "$ci_target_dir"
printf '==> project site\n'
site_dir=packages/tcg-tpm.github.io
site_out=$(mktemp -d "$ci_target_dir/site.XXXXXXXX")
trap 'rm -rf "$site_out"' EXIT
"$site_dir/build.sh" "$site_out"
test -f "$site_out/.nojekyll" || die "site: missing .nojekyll"
for file in architecture.svg index.html site.css tpm2cd.1.html tpm2sh.1.html; do
	test -s "$site_out/$file" || die "site: missing or empty output: $file"
done
grep -Fq 'tree/main/packages/tpm2sh' "$site_out/index.html" \
	|| die "site: missing tpm2sh source link"
grep -Fq 'blob/main/packages/tpm2cd/man/man1/tpm2cd.1' "$site_out/tpm2cd.1.html" \
	|| die "site: missing tpm2cd manual source link"
selftest_dir=$(mktemp -d "$ci_target_dir/selftest.XXXXXXXX")
trap 'rm -rf "$site_out" "$selftest_dir"' EXIT
for backend in aws-lc aws-lc-fips openssl; do
	backend_flags=(--locked --no-default-features --features "$backend")
	printf '==> %s: HTTPS dependencies\n' "$backend"
	dependencies=$("$CARGO" tree "${backend_flags[@]}" -p tpm2sh --edges normal --prefix none)
	grep -q '^curl v' <<<"$dependencies" || die "$backend: missing curl dependency"
	if grep -Eq '^(ureq|rustls)([- ]|$)' <<<"$dependencies"; then
		die "$backend: unexpected ureq or rustls dependency"
	fi
	printf '==> %s: software TPM selftest\n' "$backend"
	CARGO_BUILD_BUILD_DIR="${CARGO_BUILD_BUILD_DIR:-$ci_target_dir}" \
		"$CARGO" run "${backend_flags[@]}" --target-dir "$selftest_dir" \
		-p tpm2sh --features selftest -- selftest --seed 0x1234
	needed=$(readelf -d "$selftest_dir/debug/tpm2sh")
	grep -Fq 'Shared library: [libcurl.so.4]' <<<"$needed" \
		|| die "$backend: libcurl.so.4 is not dynamically linked"

	flags=("${backend_flags[@]}" --workspace --features "tpm2sh/selftest,tpm2-service/dispatcher")
	printf '==> %s: cargo clippy\n' "$backend"
	"$CARGO" clippy "${flags[@]}" --all-targets

	printf '==> %s: cargo doc\n' "$backend"
	# Serialize rustdoc and keep its search index off the macOS bind mount.
	RUSTDOCFLAGS="${RUSTDOCFLAGS:-} -D warnings" \
		"$CARGO" doc "${flags[@]}" --no-deps --jobs 1 \
		--target-dir "${CI_DOC_TARGET_DIR:-$ci_target_dir}"

	printf '==> %s: cargo test --doc\n' "$backend"
	"$CARGO" test "${flags[@]}" --doc
done

if [[ -n "${CI_MSRV:-}" ]]; then
	version="$(sed -n 's/^rust-version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml)"
	[[ -n "$version" ]] || die "no rust-version in Cargo.toml"
	printf '==> MSRV cargo +%s\n' "$version"
	require_command rustup
	rustup toolchain install "$version"
	"$CARGO" +"$version" build --workspace --locked
	"$CARGO" +"$version" "${protocol_tests[@]}"
fi

finish_ci
