#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

source "$(dirname -- "$0")/common.sh"

platform=$1
src=$2
out=$3
docs=$4
case $platform in
	win32-x64)
		target=x86_64-pc-windows-gnu
		machine=AMD64
		repo=clang64
		package_sha=ed9141278dad21269d8694a7504a6d0bcf24141db4d9fe37e7612bf2f930404b ;;
	win32-arm64)
		target=aarch64-pc-windows-gnullvm
		machine=ARM64
		repo=clangarm64
		package_sha=e46e21bd5f1a3c36e391dbb0c7e5cf4fb6a35b2acd52e1992bfdd90fa415a310 ;;
	*) echo "Unsupported platform: $platform" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR=$work/target
export CARGO_ZIGBUILD_ZIG_PATH
CARGO_ZIGBUILD_ZIG_PATH=$(command -v "${ZIG:-zig}")
arch=${target%%-*}
runner=
if [[ $(uname -sm) == "Linux $arch" ]]; then
	runner=${WINE:-wine}
	require_command "$runner"
fi

cd "$work"
package=mingw-w64-clang-$arch-openssl-3.6.3-1-any.pkg.tar.zst
url=https://repo.msys2.org/mingw/$repo/$package
curl -fsSL --retry 3 -o "$package" "$url"
printf '%s  %s\n' "$package_sha" "$package" | shasum -a 256 -c -

# Trust only the MSYS2 packager key that signed these two archives.
keyring_commit=d3ca882336e9c7ee6d2d81d03d732d5aa87406aa
key_sha=19565816a475b948c05d9cee76063f84b3b19de98015a950827ab2a896ab839f
curl -fsSL --retry 3 -o lazka.asc \
	"https://raw.githubusercontent.com/msys2/msys2-keyring/$keyring_commit/packager/lazka.asc"
printf '%s  lazka.asc\n' "$key_sha" | shasum -a 256 -c -
gpg --no-options --homedir "$work" --batch --dearmor -o signer.gpg lazka.asc
curl -fsSL --retry 3 -o "$package.sig" "$url.sig"
gpgv --keyring "$work/signer.gpg" "$package.sig" "$package"

dll_arch=${platform#win32-}
crypto=libcrypto-3-$dll_arch.dll
ssl=libssl-3-$dll_arch.dll
archive=${package%.zst}
zstd -dc "$package" > "$archive"
tar -xf "$archive" "$repo/include/openssl" \
	"$repo/lib/libcrypto.dll.a" "$repo/lib/libssl.dll.a" \
	"$repo/bin/$crypto" "$repo/bin/$ssl" "$repo/share/licenses/openssl/LICENSE"
# Zig looks for .lib files. Keep static archives out of its search path.
ln -s libcrypto.dll.a "$repo/lib/crypto.lib"
ln -s libssl.dll.a "$repo/lib/ssl.lib"
export OPENSSL_INCLUDE_DIR=$work/$repo/include OPENSSL_LIB_DIR=$work/$repo/lib OPENSSL_STATIC=0
export "CFLAGS_${target//-/_}=-I$OPENSSL_INCLUDE_DIR"

clang_dir=$("${CLANG_PATH:-clang}" -print-resource-dir)
mingw_dirs=$("$CARGO_ZIGBUILD_ZIG_PATH" libc -includes -target "$arch-windows-gnu")
bindgen_args="--target=$arch-pc-windows-gnu -isystem \"$clang_dir/include\""
while IFS= read -r dir; do
	bindgen_args+=" -isystem \"$dir\""
done <<< "$mingw_dirs"
export BINDGEN_EXTRA_CLANG_ARGS="$bindgen_args ${BINDGEN_EXTRA_CLANG_ARGS:-}"

bundle=$work/tpm2sh
mkdir "$bundle"
cp "$repo/share/licenses/openssl/LICENSE" "$bundle/LICENSE-OpenSSL.txt"
cp "$repo/bin/$crypto" "$repo/bin/$ssl" "$bundle/"
cd "$src"
zigbuild=${CARGO_ZIGBUILD:-cargo-zigbuild}
"$zigbuild" clippy --locked --target "$target" --workspace --all-targets \
	--features tpm2sh/selftest,tpm2-service/dispatcher,tpm2-service/in-process \
	--features tpm2-service/qemu,tpm2-service/vtpm-proxy
if [[ $platform == win32-arm64 ]]; then
	# Zig does not link the unwinder requested by Rust's gnullvm target implicitly.
	for binary in tpm2sh tpm2cd; do
		"$zigbuild" rustc --locked --release --target "$target" -p "$binary" \
			--bin "$binary" -- -C link-arg=-lunwind
	done
else
	"$zigbuild" zigbuild --locked --release --target "$target" -p tpm2sh -p tpm2cd
fi
cp "$CARGO_TARGET_DIR/$target/release/"{tpm2sh,tpm2cd}.exe "$bundle/"
curl_src=$(curl_source_dir) || die 'Cannot locate vendored libcurl source'
cp "$curl_src/COPYING" "$bundle/LICENSE-libcurl.txt"
cp "$docs"/* "$bundle/"

cd "$work"
executables=(tpm2sh.exe tpm2cd.exe)
for binary in "${executables[@]}" "$crypto" "$ssl"; do
	"${LLVM_READOBJ:-llvm-readobj}" --file-headers --coff-imports "tpm2sh/$binary" > "$binary.headers"
	grep -q "Machine: IMAGE_FILE_MACHINE_$machine " "$binary.headers"
	awk '$1 == "Name:" {print tolower($2)}' "$binary.headers" > "$binary.imports"
	if grep -Ei 'Name: (lib(gcc|winpthread|stdc\+\+)|zlib)' "$binary.headers"; then
		echo "Unexpected runtime dependency in $binary" >&2
		exit 1
	fi
done
for binary in "${executables[@]}"; do
	grep -Fxq 'tbs.dll' "$binary.imports"
	grep -Fq 'Symbol: Tbsip_Submit_Command ' "$binary.headers"
	grep -Fxq "$crypto" "$binary.imports"
done
grep -Fxq "$ssl" tpm2sh.exe.imports
grep -Fxq "$crypto" "$ssl.imports"
zip -qr "tpm2sh-$platform.zip" tpm2sh
unzip -tq "tpm2sh-$platform.zip"
if [[ -n $runner ]]; then
	unzip -q "tpm2sh-$platform.zip" -d check
	WINEPREFIX="$work/wine" "$runner" check/tpm2sh/tpm2sh.exe --version
	WINEPREFIX="$work/wine" "$runner" check/tpm2sh/tpm2cd.exe --version
fi
mv "tpm2sh-$platform.zip" "$out/"
