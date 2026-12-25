#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

CARGO=${CARGO:-cargo}
if [[ -z ${CONTAINER:-} ]]; then
	case $(uname -s) in
		Darwin) CONTAINER=container ;;
		*) CONTAINER=docker ;;
	esac
fi
export CONTAINER

require() {
	command -v "$1" >/dev/null || { echo "Missing command: $1" >&2; exit 1; }
}

for tool in git tar shasum; do require "$tool"; done
cd "$(git rev-parse --show-toplevel)"
case $(uname -s) in
	Darwin|Linux) ;;
	*) echo 'Packaging requires macOS or Linux.' >&2; exit 1 ;;
esac
source scripts/platforms.sh package
for platform in "${platforms[@]}"; do
	case $platform in
		darwin-arm64)
			[[ $(uname -sm) == 'Darwin arm64' ]] || { echo 'Requires Apple Silicon.' >&2; exit 1; }
			for tool in "$CARGO" install_name_tool otool codesign jq; do require "$tool"; done
			if [[ -z ${OPENSSL_DIR:-} ]]; then
				require brew
				OPENSSL_DIR=$(brew --prefix openssl@3)
			fi ;;
		linux-*) require "$CONTAINER" ;;
		win32-*)
			if [[ -z ${LLVM_READOBJ:-} ]]; then
				LLVM_READOBJ=llvm-readobj
				if [[ $(uname -s) == Darwin ]] && ! command -v llvm-readobj >/dev/null \
					&& command -v brew >/dev/null; then
					LLVM_READOBJ=$(brew --prefix llvm)/bin/llvm-readobj
				fi
			fi
			for tool in "$CARGO" "${CARGO_ZIGBUILD:-cargo-zigbuild}" "${ZIG:-zig}" \
				curl gpg gpgv jq zstd "$LLVM_READOBJ" zip unzip; do
				require "$tool"
			done ;;
	esac
done

commit=$(git rev-parse HEAD)
status=$(git status --porcelain --untracked-files=normal)
if [[ -n $status ]]; then
	echo 'Commit changes before packaging: packages are built from HEAD.' >&2
	exit 1
fi
mkdir -p target/artifacts
work=$(mktemp -d "$PWD/target/package.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
src=$work/source
out=$work/artifacts
mkdir "$src" "$out"
git archive "$commit" | tar -xf - -C "$src"

# Give the desktop archives local man-page links and links to the source examples.
docs=$work/docs
mkdir "$docs"
cp "$src/packages/tpm2sh/LICENSE" "$src/packages/tpm2sh/man/man1/tpm2sh.1" \
	"$src/packages/tpm2cd/man/man1/tpm2cd.1" \
	"$src"/packages/tpm2-protocol/LICENSE-{Apache-2.0,MIT} "$docs/"
sed -e 's|man/man1/tpm2sh\.1|tpm2sh.1|' \
	-e "s|](examples/|](https://github.com/puavo-org/tpm2-library/tree/$commit/packages/tpm2sh/examples/|g" \
	"$src/packages/tpm2sh/README.md" > "$docs/README.md"
sed 's|man/man1/tpm2cd\.1|tpm2cd.1|' \
	"$src/packages/tpm2cd/README.md" > "$docs/tpm2cd.md"

package_mac() {
	local bundle=$work/tpm2sh binary lib dep deps curl_manifest
	mkdir "$bundle"
	(cd "$src" && OPENSSL_STATIC=0 OPENSSL_DIR="$OPENSSL_DIR" \
		"$CARGO" build --locked --release -p tpm2sh -p tpm2cd --target-dir "$work/mac")
	cp "$work/mac/release/"{tpm2sh,tpm2cd} "$docs"/* "$bundle/"
	cp "$OPENSSL_DIR/LICENSE.txt" "$bundle/LICENSE-OpenSSL.txt"
	curl_manifest=$(cd "$src" && "$CARGO" metadata --locked --format-version 1 \
		| jq -er '.packages[] | select(.name == "curl-sys") | .manifest_path')
	cp "${curl_manifest%/*}/curl/COPYING" "$bundle/LICENSE-libcurl.txt"
	for lib in libcrypto.3.dylib libssl.3.dylib; do
		cp "$OPENSSL_DIR/lib/$lib" "$bundle/"
		chmod u+w "$bundle/$lib"
		install_name_tool -id "@loader_path/$lib" "$bundle/$lib"
	done
	local binaries=(libcrypto.3.dylib libssl.3.dylib tpm2sh tpm2cd)
	local name
	for name in "${binaries[@]}"; do
		binary=$bundle/$name
		deps=$(otool -L "$binary" | awk '$1 ~ /^\/.*\/lib(crypto|ssl)\.3\.dylib$/ {print $1}')
		while IFS= read -r dep; do
			[[ -n $dep ]] || continue
			install_name_tool -change "$dep" "@loader_path/${dep##*/}" "$binary"
		done <<< "$deps"
		codesign --force --sign - "$binary"
	done
	COPYFILE_DISABLE=1 tar -czf "$out/$artifact" -C "$work" tpm2sh
	mkdir "$work/extracted"
	tar -xzf "$out/$artifact" -C "$work/extracted"
	bundle=$work/extracted/tpm2sh
	for name in "${binaries[@]}"; do
		binary=$bundle/$name
		codesign --verify "$binary"
		otool -L "$binary" | awk '
			NR == 1 || $1 ~ /^\/(usr\/lib|System\/Library)\// { next }
			$1 ~ /^@loader_path\/lib(crypto|ssl)\.3\.dylib$/ { next }
			{ print "Unexpected dependency: " $0 > "/dev/stderr"; exit 1 }
		'
	done
	for lib in libcrypto.3.dylib libssl.3.dylib; do
		otool -L "$bundle/tpm2sh" | grep -F "@loader_path/$lib"
	done
	"$bundle/tpm2sh" --version
	"$bundle/tpm2cd" --version
	test "$("$bundle/tpm2sh" return-code 0x101)" = TPM_RC_FAILURE
}

for platform in "${platforms[@]}"; do
	echo "==> $platform ($commit)"
	case $platform in
		darwin-arm64)
			platform_files "$platform"
			artifact=${files[0]}
			package_mac ;;
		linux-*) "$src/scripts/package-linux.sh" "$platform" "$src" "$out" ;;
		win32-*) LLVM_READOBJ="$LLVM_READOBJ" "$src/scripts/package-windows.sh" "$platform" "$src" "$out" "$docs" ;;
	esac
done

for artifact in "${artifacts[@]}"; do
	(
		cd "$out"
		test -s "$artifact"
		shasum -a 256 "$artifact" > "$artifact.sha256"
		printf '%s\n' "$commit" > "$artifact.commit"
		shasum -a 256 -c "$artifact.sha256"
		test "$(<"$artifact.commit")" = "$(git -C "$OLDPWD" rev-parse HEAD)"
	)
done
mv "$out"/* target/artifacts/
