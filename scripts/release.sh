#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

source "$(dirname -- "$0")/common.sh"

man_pages=(
	packages/tpm2sh/man/man1/tpm2sh.1
	packages/tpm2cd/man/man1/tpm2cd.1
)
release_files=(Cargo.toml Cargo.lock "${man_pages[@]}")

require_clean_tree() {
	local status
	status=$(git status --porcelain --untracked-files=normal)
	[[ -z $status ]] || die 'working directory is not clean'
}

version_gt() {
	[[ $1 != "$2" && $(printf '%s\n' "$1" "$2" | sort -V | tail -n 1) == "$1" ]]
}

next_ver=${1:-}
version_pattern='^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$'
[[ -n $next_ver ]] || die 'usage: make release VERSION=X.Y.Z'
[[ $next_ver =~ $version_pattern ]] || die "invalid version: $next_ver"

CARGO=${CARGO:-cargo}
for tool in git "$CARGO" python3 awk sort tail; do
	require_command "$tool"
done
root=$(git rev-parse --show-toplevel)
cd "$root"
[[ $(git symbolic-ref --quiet HEAD) == refs/heads/main ]] || die 'release requires main'
[[ $(git rev-parse --is-shallow-repository) == false ]] || die 'shallow repository'
require_clean_tree
head=$(git rev-parse HEAD)
existing=$(git tag -l "$next_ver")
[[ -z $existing ]] || die "tag $next_ver already exists"

cur_ver=$(awk -F '"' '/^version = "/ { print $2; exit }' Cargo.toml)
[[ $cur_ver =~ $version_pattern ]] || die 'invalid workspace version in Cargo.toml'
previous=$(git tag --merged HEAD --sort=-v:refname --list '[0-9]*.[0-9]*.[0-9]*' |
	awk -v pattern="$version_pattern" '!found && $0 ~ pattern { print; found = 1 }')
if [[ -n $previous ]]; then
	version_gt "$next_ver" "$previous" || die "$next_ver is not greater than $previous"
	[[ $next_ver == "$cur_ver" ]] || version_gt "$next_ver" "$cur_ver" \
		|| die "$next_ver is less than workspace version $cur_ver"
	log=$(git log --no-merges --format='- %s (%an)' "refs/tags/$previous..$head" --)
	[[ -n $log ]] || die 'no changes since the previous release'
else
	[[ $next_ver == "$cur_ver" ]] || die "first release must match workspace version $cur_ver"
	log='- Initial release'
fi

signing_check_tag="tpm2-library-signing-check-$next_ver-$$"
git tag -s "$signing_check_tag" -m 'tpm2-library release signing check' \
	|| die 'cannot sign release tags'
git tag -d "$signing_check_tag" >/dev/null

if [[ $next_ver != "$cur_ver" ]]; then
	trap 'git restore -- "${release_files[@]}"' EXIT
	python3 - "$cur_ver" "$next_ver" "${man_pages[@]}" <<'PY'
import pathlib, re, sys
from datetime import date

cur_ver, next_ver = sys.argv[1:3]
path = pathlib.Path("Cargo.toml")
text = path.read_text()
new, n = re.subn(
    rf'(?m)^(version = "){re.escape(cur_ver)}(")$',
    rf'\g<1>{next_ver}\2',
    text,
    count=1,
)
if n != 1:
    raise SystemExit("failed to update workspace.package version")
new, n = re.subn(
    rf'(version = "){re.escape(cur_ver)}(")',
    rf'\g<1>{next_ver}\2',
    new,
)
if n < 1:
    raise SystemExit("failed to update workspace.dependencies versions")

updates = {path: new}
release_date = date.today()
for man_page in map(pathlib.Path, sys.argv[3:]):
    if not man_page.is_file():
        raise SystemExit(f"missing man page: {man_page}")
    name = man_page.stem
    header = rf'^\.TH[ \t]+{name.upper()}[ \t]+1[ \t]+"[^"]*"[ \t]+"{name} [^"]*"'
    updated_man, n = re.subn(
        header,
        f'.TH {name.upper()} 1 "{release_date}" "{name} {next_ver}"',
        man_page.read_text(),
        count=1,
        flags=re.MULTILINE,
    )
    if n != 1:
        raise SystemExit(f"failed to update {man_page}")
    updates[man_page] = updated_man

for path, text in updates.items():
    path.write_text(text)
PY

	"$CARGO" update --workspace --offline --quiet
fi
grep -A2 '^name = "tpm2-protocol"' Cargo.lock | grep -Fx "version = \"$next_ver\"" >/dev/null \
	|| die "wrong version in Cargo.lock"
for page in "${man_pages[@]}"; do
	grep -Fq "\"$(basename "$page" .1) $next_ver\"" "$page" || die "wrong version in $page"
done

CI_PACKAGE=0 ./scripts/ci.sh
[[ $(git symbolic-ref --quiet HEAD) == refs/heads/main && $(git rev-parse HEAD) == "$head" ]] \
	|| die 'HEAD changed during validation'
if [[ $next_ver != "$cur_ver" ]]; then
	git commit -s -q -m "Bump the version to $next_ver" -- "${release_files[@]}"
	trap - EXIT
fi
require_clean_tree

sob="Signed-off-by: $(git config user.name) <$(git config user.email)>"
git tag -s "$next_ver" -F - <<EOF
tpm2-library $next_ver

$log

$sob
EOF

printf 'tagged %s\n' "$next_ver"
