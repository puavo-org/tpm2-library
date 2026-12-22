#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen
#
# Attests the boot state of this machine to server.sh.
#
# Usage: client.sh [ADDRESS [PORT [EVENT_LOG]]]
#
# The client connects to ADDRESS (default 127.0.0.1) and PORT (default
# 23230). It creates an attestation key under the TCG low-range RSA EK,
# proves with the server's challenge that both reside in the same TPM, and
# then quotes the PCRs selected by the server. EVENT_LOG defaults to the
# firmware event log of the Linux TPM driver.

set -euo pipefail
umask 077

address=${1:-127.0.0.1}
port=${2:-23230}
log=$(realpath -e -- "${3:-/sys/kernel/security/tpm0/binary_bios_measurements}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

send() { base64 -w0 -- "$1"; printf '\n'; }

# Accept the base64 encoding of up to 16 MiB, the event log limit of verify.
recv() {
	local line
	IFS= read -r -t 90 -n 22369625 line
	if [[ $line == REJECT ]]; then
		printf 'Attestation rejected\n' >&2
		return 1
	fi
	[[ -n $line && ${#line} -le 22369624 ]]
	printf '%s' "$line" | base64 -d > "$1"
}

session() {
	cd -- "$work"
	export TPM2SH_VTPM="$PWD/cache"
	local ek ak nonce selection verdict
	local max_event_log=$((16 * 1024 * 1024)) size

	ek=$(tpm2sh create-primary --ek rsa-2048:sha256)
	tpm2sh create "$ek" ecc-nist-p256:sha256:ecdsa -O ak.tpm \
		--enrollment enrollment.pem >&2
	ak=$(tpm2sh load "$ek" -I ak.tpm)
	send enrollment.pem
	recv challenge.bin
	tpm2sh activate "$ak" -I challenge.bin | send -
	rm -- challenge.bin

	read -r -t 90 -n 256 nonce selection
	[[ $nonce =~ ^[0-9a-f]{32,128}$ && $selection =~ ^[a-z0-9:,+]{1,128}$ ]]
	tpm2sh quote "$ak" --nonce "$nonce" --pcrs "$selection" -O quote.bin >&2
	head -c "$((max_event_log + 1))" -- "$log" > boot.log
	size=$(wc -c < boot.log)
	if (( size > max_event_log )); then
		printf 'Event log exceeds 16 MiB\n' >&2
		return 1
	fi
	send quote.bin
	send boot.log
	IFS= read -r -t 90 -n 16 verdict
	if [[ $verdict != OK ]]; then
		printf 'Attestation rejected\n' >&2
		return 1
	fi
	printf 'Attestation accepted\n' >&2
}

export log work
export -f send recv session
socat "TCP:$address:$port,retry=20,interval=0.1,connect-timeout=1" \
	'EXEC:bash -euo pipefail -c session,nofork'
