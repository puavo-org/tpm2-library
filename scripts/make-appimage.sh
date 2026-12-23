#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen
# Run inside the target container from the read-only source archive.

set -euo pipefail
umask 022

platform=$1
host=$2
case "$platform:$(dpkg --print-architecture)" in
	linux-arm64:arm64)
		arch=aarch64
		runtime_sha=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444
		;;
	linux-x64:amd64)
		arch=x86_64
		runtime_sha=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
		;;
	*) echo "wrong container architecture for $platform" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
url=https://github.com/AppImage/type2-runtime/releases/download/20251108
curl -fsSL --retry 3 "$url/runtime-$arch" -o "$work/runtime"
printf '%s  %s\n' "$runtime_sha" "$work/runtime" | sha256sum -c -

curl_manifest=$(cargo metadata --locked --format-version 1 \
	| jq -er '.packages[] | select(.name == "curl-sys") | .manifest_path')
curl_src=${curl_manifest%/*}/curl
curl_install=$work/libcurl
curl_build=$work/curl-build
cmake -S "$curl_src" -B "$curl_build" \
	-DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$curl_install" \
	-DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_RPATH=\$ORIGIN \
	-DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DHTTP_ONLY=ON \
	-DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF -DBUILD_EXAMPLES=OFF \
	-DCMAKE_DISABLE_FIND_PACKAGE_Perl=ON -DENABLE_CURL_MANUAL=OFF \
	-DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF \
	-DCURL_USE_OPENSSL=ON -DENABLE_THREADED_RESOLVER=ON \
	-DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF -DUSE_NGHTTP2=OFF \
	-DUSE_LIBIDN2=OFF -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF
cmake --build "$curl_build" --parallel "${CARGO_BUILD_JOBS:-2}"
cmake --install "$curl_build"

# Keep libssl even when only libcrypto symbols are referenced.
PKG_CONFIG_PATH="$curl_install/lib/pkgconfig" OPENSSL_STATIC=0 \
	cargo rustc --locked --release -p tpm2sh --bin tpm2sh \
	--target-dir "$work/target" -- \
	-C link-arg=-Wl,--push-state,--no-as-needed,-lssl,-lcrypto,--pop-state \
	-C link-arg=-Wl,-rpath,\$ORIGIN/../lib

app=$work/AppDir
bin=$app/usr/bin/tpm2sh
licenses=$app/usr/share/licenses/tpm2sh
mkdir -p "$app/usr/bin" "$app/usr/lib" "$licenses"
install -m 755 "$work/target/release/tpm2sh" "$bin"
ln -s usr/bin/tpm2sh "$app/AppRun"
mkdir -p "$app/usr/share/man/man1"
install -m 644 man/man1/tpm2sh.1 "$app/usr/share/man/man1/"
if ! readelf -p .comment "$bin" | grep -Fq ' mold '; then
	echo 'tpm2sh was not linked with mold' >&2
	exit 1
fi
needed=$(readelf -d "$bin" | awk '/\(NEEDED\)/ {print $NF}')
if ! grep -Fxq '[libcurl.so.4]' <<<"$needed"; then
	echo 'missing DT_NEEDED: libcurl.so.4' >&2
	exit 1
fi
install -m 644 "$curl_install/lib/libcurl.so.4" "$app/usr/lib/libcurl.so.4"
for lib in libcrypto.so.3 libssl.so.3 libgcc_s.so.1; do
	if ! grep -Fxq "[$lib]" <<<"$needed"; then
		echo "missing DT_NEEDED: $lib" >&2
		exit 1
	fi
	path=$(gcc -print-file-name="$lib")
	install -m 644 "$path" "$app/usr/lib/$lib"
done

cp crates/sh/LICENSE crates/protocol/LICENSE-{Apache-2.0,MIT} "$licenses/"
install -m 644 "$curl_src/COPYING" "$licenses/LICENSE-libcurl.txt"
for package in libssl3 libgcc-s1; do
	cp "/usr/share/doc/$package/copyright" "$licenses/$package.copyright"
done
cp /usr/share/common-licenses/GPL-3 "$licenses/"
cat >"$licenses/AppImage-runtime.LICENSE" <<'EOF'
MIT License

Copyright (c) 2004-23 probonopd

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

The AppImage runtime executable contains statically linked code from
the following third party libraries, which are licensed under
the following terms:

* musl libc, licensed under the terms of
  https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT
* libfuse, licensed under the terms of
  https://github.com/libfuse/libfuse/blob/master/LGPL2.txt
* squashfuse, licensed under the terms of
  https://github.com/vasi/squashfuse/blob/master/LICENSE
* libzstd, licensed under the terms of
  https://github.com/facebook/zstd/blob/dev/LICENSE
* zlib, licensed under the terms of
  https://zlib.net/zlib_license.html
EOF

cat >"$app/tpm2sh.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=tpm2sh
Exec=tpm2sh
Icon=tpm2sh
Categories=System;Security;
Terminal=true
EOF
cat >"$app/tpm2sh.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32">
  <path stroke="#888" stroke-width="2" d="M4 10h24M4 16h24M4 22h24M10 4v24M16 4v24M22 4v24"/>
  <rect x="7" y="7" width="18" height="18" rx="2" fill="#245"/>
</svg>
EOF
ln -s tpm2sh.svg "$app/.DirIcon"

image=$work/tpm2sh-$platform.AppImage
mksquashfs "$app" "$work/root.squashfs" -noappend -all-root -no-progress
cat "$work/runtime" "$work/root.squashfs" >"$image"
chmod 755 "$image"

machine=${host##* }
[[ $machine == arm64 ]] && machine=aarch64
if [[ $machine != "$arch" ]]; then
	# Neither Rosetta nor QEMU binfmt_misc accepts the runtime's ELF header.
	# Extract its payload directly.
	unsquashfs -no-progress -offset "$(stat -c %s "$work/runtime")" \
		-d "$work/extracted" "$image"
	version=$("$work/extracted/AppRun" --version)
else
	version=$(APPIMAGE_EXTRACT_AND_RUN=1 "$image" --version)
fi
if [[ $version != 'tpm2sh '* ]]; then
	echo "bad version: $version" >&2
	exit 1
fi
printf '%s\n' "$version"
install -m 755 "$image" /out/
