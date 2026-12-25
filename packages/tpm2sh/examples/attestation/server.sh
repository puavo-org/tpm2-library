#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

# Usage: server.sh CA_DIR BASELINE [ADDRESS [PORT]]
# See README.md for setup and defaults. Messages are single lines of base64.
# Test only: The connection is unauthenticated and unencrypted.

set -euo pipefail
umask 077

source "$(dirname -- "$0")/framing.sh"

usage='usage: server.sh CA_DIR BASELINE [ADDRESS [PORT]]'
ca=$(realpath -e -- "${1:?$usage}")
baseline=$(realpath -e -- "${2:?$usage}")
address=${3:-127.0.0.1}
port=${4:-23230}
pcrs=sha256:0,2,7
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

reject() { printf 'REJECT\n'; exit 1; }

session() {
	cd -- "$work"
	local nonce

	recv > enrollment.pem
	tpm2sh challenge enrollment.pem --ca "$ca" --offline \
		--state pending.bin -O challenge.bin >&2 || reject
	send challenge.bin
	recv | tpm2sh enroll pending.bin -O enrolled.ak >&2 || reject
	rm -- challenge.bin

	nonce=$(openssl rand -hex 32)
	printf '%s %s\n' "$nonce" "$pcrs"
	recv > quote.bin
	recv > boot.log
	tpm2sh verify enrolled.ak --nonce "$nonce" --baseline "$baseline" \
		--event-log boot.log -I quote.bin >&2 || reject
	printf 'OK\n'
	printf 'Attestation accepted\n' >&2
}

export ca baseline pcrs work
export -f send recv reject session
socat "TCP-LISTEN:$port,bind=$address,reuseaddr" \
	'EXEC:bash -euo pipefail -c session,nofork'
