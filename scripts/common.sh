# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen
# shellcheck shell=bash

die() {
	printf '%s\n' "$1" >&2
	exit 1
}

require_command() {
	command -v "$1" >/dev/null 2>&1 || die "Missing command: $1"
}

curl_source_dir() {
	local manifest
	manifest=$(
		cd -- "${1:-.}" || exit 1
		"${CARGO:-cargo}" metadata --locked --format-version 1 |
			jq -er '.packages[] | select(.name == "curl-sys") | .manifest_path'
	) || return
	printf '%s\n' "${manifest%/*}/curl"
}
