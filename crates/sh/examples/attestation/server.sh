#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen
#
# Verifies one remote attestation client and prints its verdict.
#
# Usage: server.sh CA_DIR BASELINE [ADDRESS [PORT]]
#
# CA_DIR is the challenge CA directory described in tpm2sh(1). The server
# runs challenge with --offline, so CA_DIR also holds the intermediate
# certificates in issuers/ and current revocation lists in crls/.
#
# BASELINE holds the PCR values of a trusted boot of the client
# configuration. Record it on the client with:
#
#   tpm2sh read --pcrs sha256:0,2,7 -O baseline.txt
#
# The server listens on ADDRESS (default 127.0.0.1) and PORT (default 23230)
# for a single client and needs no TPM. Each message is one line of base64.
# The connection is unauthenticated and unencrypted. Outside a test setup,
# carry it over TLS or SSH.

set -euo pipefail
umask 077

usage='usage: server.sh CA_DIR BASELINE [ADDRESS [PORT]]'
ca=$(realpath -e -- "${1:?$usage}")
baseline=$(realpath -e -- "${2:?$usage}")
address=${3:-127.0.0.1}
port=${4:-23230}
pcrs=sha256:0,2,7
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

send() { base64 -w0 -- "$1"; printf '\n'; }

# Accept the base64 encoding of up to 16 MiB, the event log limit of verify.
recv() {
	local line
	IFS= read -r -t 90 -n 22369625 line
	[[ -n $line && ${#line} -le 22369624 ]]
	printf '%s' "$line" | base64 -d > "$1"
}

reject() { printf 'REJECT\n'; exit 1; }

session() {
	cd -- "$work"
	local nonce

	recv enrollment.pem
	tpm2sh challenge enrollment.pem --ca "$ca" --offline \
		--secret expected.bin -O challenge.bin >&2 || reject
	send challenge.bin
	recv response.bin
	cmp -s expected.bin response.bin || reject
	rm -- expected.bin response.bin challenge.bin

	nonce=$(openssl rand -hex 32)
	printf '%s %s\n' "$nonce" "$pcrs"
	recv quote.bin
	recv boot.log
	tpm2sh verify enrollment.pem --nonce "$nonce" --baseline "$baseline" \
		--event-log boot.log -I quote.bin >&2 || reject
	printf 'OK\n'
	printf 'Attestation accepted\n' >&2
}

export ca baseline pcrs work
export -f send recv reject session
socat "TCP-LISTEN:$port,bind=$address,reuseaddr" \
	'EXEC:bash -euo pipefail -c session,nofork'
