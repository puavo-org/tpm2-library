#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

site=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
if [[ $# -gt 1 ]]; then
	printf 'usage: %s [output-directory]\n' "$0" >&2
	exit 2
fi
out=${1:-$site/dist}
case $out in
	/*) ;;
	*) out=$PWD/$out ;;
esac
[[ $out == / ]] || out=${out%/}
out_name=$(basename -- "$out")
case $out_name in
	.|..)
		printf '%s: invalid output directory: %s\n' "$0" "$out" >&2
		exit 2 ;;
esac
if ! command -v mandoc >/dev/null 2>&1; then
	printf '%s: mandoc is required to render the manuals\n' "$0" >&2
	exit 1
fi
if [[ ! -x $site/node_modules/.bin/eleventy ]]; then
	printf '%s: install the site dependencies with npm ci\n' "$0" >&2
	exit 1
fi
mkdir -p -- "$(dirname -- "$out")"
out_parent=$(CDPATH='' cd -- "$(dirname -- "$out")" && pwd -P)
out=$out_parent/$out_name
ancestor=$site
while :; do
	if [[ $out -ef $ancestor ]]; then
		printf '%s: refusing to replace %s\n' "$0" "$out" >&2
		exit 2
	fi
	[[ $ancestor == / ]] && break
	ancestor=${ancestor%/*}
	ancestor=${ancestor:-/}
done
tmp=$(mktemp -d "$out_parent/.site.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
(cd "$site" && ./node_modules/.bin/eleventy --output="$tmp")
rm -rf -- "$out"
mv -- "$tmp" "$out"
trap - EXIT
