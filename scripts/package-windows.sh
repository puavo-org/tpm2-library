#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

platform=$1
src=$2
out=$3
case $platform in
	win32-x64) target=x86_64-pc-windows-gnu; config=mingw64; machine=AMD64 ;;
	win32-arm64) target=aarch64-pc-windows-gnullvm; config=mingwarm64; machine=ARM64 ;;
	*) echo "Unsupported platform: $platform" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR=$work/target
export CARGO_ZIGBUILD_ZIG_PATH
CARGO_ZIGBUILD_ZIG_PATH=$(command -v "${ZIG:-zig}")
arch=${target%%-*}
cc="$CARGO_ZIGBUILD_ZIG_PATH cc -target $arch-windows-gnu"

# Use the same OpenSSL sources for both MinGW targets. The openssl-src
# build script does not map aarch64-pc-windows-gnullvm to mingwarm64.
crate=openssl-src-300.6.1+3.6.3
sha=46eb8fb9fb3b61ce1c0f8a026c4c1a0714d3a9e138e7fbde78753ce2babc3846
cd "$work"
curl -fsSL --retry 3 "https://static.crates.io/crates/openssl-src/$crate.crate" -o openssl.crate
printf '%s  openssl.crate\n' "$sha" | shasum -a 256 -c -
tar -xf openssl.crate "$crate/openssl"
cd "$crate/openssl"
CC="$cc" AR="$CARGO_ZIGBUILD_ZIG_PATH ar" RANLIB="$CARGO_ZIGBUILD_ZIG_PATH ranlib" \
	perl Configure "$config" no-shared no-tests no-apps no-module no-dso no-engine \
	no-makedepend --prefix="$work/install" --libdir=lib
make -s -j"${JOBS:-4}" build_libs
make -s install_dev

bundle=$work/tpm2sh
mkdir "$bundle"
cp LICENSE.txt "$bundle/LICENSE-OpenSSL.txt"
cd "$src"
export OPENSSL_DIR=$work/install OPENSSL_STATIC=1
zigbuild=${CARGO_ZIGBUILD:-cargo-zigbuild}
"$zigbuild" clippy --locked --target "$target" --workspace --all-targets \
	--features tpm2sh/selftest,tpm2-service/dispatcher,tpm2-service/in-process \
	--features tpm2-service/qemu,tpm2-service/vtpm-proxy
if [[ $platform == win32-arm64 ]]; then
	# Zig does not link the unwinder requested by Rust's gnullvm target implicitly.
	"$zigbuild" rustc --locked --release --target "$target" -p tpm2sh -- -C link-arg=-lunwind
else
	"$zigbuild" zigbuild --locked --release --target "$target" -p tpm2sh
fi
cp "$CARGO_TARGET_DIR/$target/release/tpm2sh.exe" "$bundle/"
cp crates/sh/LICENSE man/man1/tpm2sh.1 crates/protocol/LICENSE-{Apache-2.0,MIT} "$bundle/"
sed 's|../../man/man1/tpm2sh\.1|tpm2sh.1|' crates/sh/README.md > "$bundle/README.md"

cd "$work"
llvm-readobj --file-headers --coff-imports tpm2sh/tpm2sh.exe > headers
grep -q "Machine: IMAGE_FILE_MACHINE_$machine " headers
grep -Fiq 'Name: tbs.dll' headers
grep -Fq 'Symbol: Tbsip_Submit_Command ' headers
if grep -Ei 'Name: (lib(ssl|crypto|gcc|winpthread|stdc\+\+)|zlib)' headers; then
	echo 'Unexpected runtime dependency in tpm2sh.exe' >&2
	exit 1
fi
zip -qr "tpm2sh-$platform.zip" tpm2sh
unzip -tq "tpm2sh-$platform.zip"
mv "tpm2sh-$platform.zip" "$out/"
