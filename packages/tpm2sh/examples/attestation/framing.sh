# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen
# shellcheck shell=bash

MAX_EVENT_LOG=$((16 * 1024 * 1024))
MAX_ENCODED=$((4 * ((MAX_EVENT_LOG + 2) / 3)))
export MAX_EVENT_LOG MAX_ENCODED

send() {
	base64 -w0 -- "$1"
	printf '\n'
}

recv() {
	local line
	IFS= read -r -t 90 -n "$((MAX_ENCODED + 1))" line || return 1
	if [[ $line == REJECT ]]; then
		printf 'Attestation rejected\n' >&2
		return 1
	fi
	[[ -n $line && ${#line} -le $MAX_ENCODED ]] || return 1
	printf '%s' "$line" | base64 -d
}
