#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

if [[ $# -gt 1 ]]; then
	printf 'usage: %s [output-directory]\n' "$0" >&2
	exit 2
fi
if ! command -v mandoc >/dev/null 2>&1; then
	printf '%s: mandoc is required to render the manuals\n' "$0" >&2
	exit 1
fi

site=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
root=$(CDPATH='' cd -- "$site/../.." && pwd -P)
if [[ -n ${1:-} ]]; then
	out=$1
	case $out in
		/*) ;;
		*) out=$PWD/$out ;;
	esac
else
	out=$site/dist
fi
[[ $out == / ]] || out=${out%/}
out_name=$(basename -- "$out")
case $out_name in
	.|..)
		printf '%s: invalid output directory: %s\n' "$0" "$out" >&2
		exit 2 ;;
esac
mkdir -p -- "$(dirname -- "$out")"
out_parent=$(CDPATH='' cd -- "$(dirname -- "$out")" && pwd -P)
out=$out_parent/$out_name
if [[ $out == / || $out == "$site" || $out == "$root" ]]; then
	printf '%s: refusing to replace %s\n' "$0" "$out" >&2
	exit 2
fi
tmp=$(mktemp -d "$out_parent/.site.XXXXXX")
repo=https://github.com/puavo-org/tpm2-library

for name in tpm2sh tpm2cd; do
	source=$root/packages/$name/man/man1/$name.1
	if [[ ! -f $source || ! -r $source || ! -s $source ]]; then
		printf '%s: expected a readable, nonempty manual at %s\n' "$0" "$source" >&2
		exit 1
	fi
done

trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

for file in index.html site.css architecture.svg; do
	install -m 644 "$site/$file" "$tmp/$file"
done
: > "$tmp/.nojekyll"

render() (
	name=$1
	crate=packages/$name
	manual=$crate/man/man1/$name.1
	cat <<EOF
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>$name(1) · TPM 2.0</title>
  <link rel="stylesheet" href="site.css">
</head>
<body class="manual-page">
  <header class="site-header">
    <nav aria-label="Site">
      <a class="brand" href="index.html">TPM 2.0</a>
      <ul>
        <li><a href="index.html#documentation">Documentation</a></li>
        <li><a href="$repo">Source</a></li>
        <li><a href="$repo/releases">Releases</a></li>
      </ul>
    </nav>
  </header>
  <h1>$name(1)</h1>
EOF
	mandoc -I 'os=TPM 2.0' -T html -O fragment -W error,stop "$root/$manual"
	cat <<EOF
  <footer class="site-footer">
    <a href="$repo/blob/main/$manual">Manual source</a>
    · <a href="$repo/blob/main/$crate/LICENSE">GPL-2.0-or-later</a>
  </footer>
</body>
</html>
EOF
)

for name in tpm2sh tpm2cd; do
	render "$name" > "$tmp/$name.1.html"
done

rm -rf -- "$out"
mv -- "$tmp" "$out"
trap - EXIT
