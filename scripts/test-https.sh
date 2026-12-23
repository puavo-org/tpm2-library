#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

binary=$1
server=
command -v openssl >/dev/null

cleanup() {
	local status=$?
	if [[ -n ${server:-} ]]; then
		kill "$server" 2>/dev/null || true
		wait "$server" 2>/dev/null || true
	fi
	if [[ $status != 0 && -s $work/server.log ]]; then
		cat "$work/server.log" >&2
	fi
	rm -rf "$work"
}

work=$(mktemp -d)
trap cleanup EXIT
mkdir "$work/public" "$work/empty"
ok='HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n'
printf '%btest issuer\n' "$ok" > "$work/public/issuer"
printf 'HTTP/1.1 302 Found\r\nLocation: /issuer\r\nContent-Length: 0\r\n\r\n' > "$work/public/redirect"
printf '%b' "$ok" > "$work/public/at-limit"
head -c 1048576 /dev/zero >> "$work/public/at-limit"
cp "$work/public/at-limit" "$work/public/over-limit"
printf x >> "$work/public/over-limit"
export TPM2SH_HTTPS_CERT="$work/cert.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
	-days 1 -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
	-keyout "$work/key.pem" -out "$TPM2SH_HTTPS_CERT"

openssl fipsinstall -module "$(openssl info -modulesdir)/fips.so" \
	-out "$work/fipsmodule.cnf" -quiet
printf '%s\n' 'openssl_conf = init' ".include $work/fipsmodule.cnf" \
	'[init]' 'providers = providers' 'alg_section = properties' \
	'[providers]' 'fips = fips_sect' 'base = base_sect' \
	'[base_sect]' 'activate = 1' '[properties]' 'default_properties = fips=yes' \
	> "$work/openssl.cnf"

coproc HTTPS {
	cd "$work/public"
	exec openssl s_server -accept 127.0.0.1:0 -HTTP \
		-cert "$TPM2SH_HTTPS_CERT" -key "$work/key.pem" 2>"$work/server.log"
}
server=$HTTPS_PID
unset TPM2SH_HTTPS_PORT
while read -rt 10 line <&"${HTTPS[0]}"; do
	if [[ $line =~ ^ACCEPT\ 127\.0\.0\.1:([0-9]+)$ ]]; then
		export TPM2SH_HTTPS_PORT=${BASH_REMATCH[1]}
		break
	fi
done
: "${TPM2SH_HTTPS_PORT:?OpenSSL server did not start}"

run_case() {
	"$binary" --include-ignored --exact "command::ek::fetch::https::$1" \
		| tee "$work/result"
	grep -Fq 'test result: ok. 1 passed;' "$work/result"
}

run_case public_addresses_only
run_case standard_ports_only
OPENSSL_CONF="$work/openssl.cnf" run_case rejects_redirect
grep -Fxq 'FILE:redirect' "$work/server.log"
if grep -Fxq 'FILE:issuer' "$work/server.log"; then
	printf 'unexpected request to redirect target\n' >&2
	exit 1
fi
OPENSSL_CONF="$work/openssl.cnf" run_case issuer_size_limit
OPENSSL_CONF="$work/openssl.cnf" run_case trusted
OPENSSL_CONF=/dev/null OPENSSL_MODULES="$work/empty" run_case missing_provider
OPENSSL_CONF="$work/openssl.cnf" run_case untrusted
