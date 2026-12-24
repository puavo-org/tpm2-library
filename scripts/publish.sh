#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

GH=${GH:-gh}
GH_REPO=${GH_REPO:-puavo-org/tpm2-library}
export GH_HOST=github.com
CARGO=${CARGO:-cargo}

die() {
	printf '%s\n' "$1" >&2
	exit 1
}

for tool in git shasum cmp mktemp jq "$GH" "$CARGO"; do
	command -v "$tool" >/dev/null || die "Missing command: $tool"
done
[[ ${GH_REPO:-} =~ ^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+$ ]] || die 'Set GH_REPO=OWNER/REPO.'
cd "$(git rev-parse --show-toplevel)"
status=$(git status --porcelain)
[[ -z $status ]] || die 'Publish from a clean checkout.'
package=$("$CARGO" pkgid --locked -p tpm2sh)
version=${1:-${package##*[@#]}}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $version == "${package##*[@#]}" ]] ||
	die "Expected version ${package##*[@#]} from Cargo.toml."
ref=refs/tags/$version
git verify-tag "$ref"
tag=$(git rev-parse "$ref")
commit=$(git rev-parse "$ref^{commit}")
[[ $commit == "$(git rev-parse HEAD)" ]] || die "Check out tag $version first."

source scripts/platforms.sh publish
# Preserve already inspected packages and draft assets when resuming an upload.
missing_platforms=()
for platform in "${platforms[@]}"; do
	platform_files "$platform"
	missing_count=0
	for file in "${files[@]}"; do
		path=target/artifacts/$file
		# Leave partial sets and dangling symlinks for validation below.
		if [[ -e $path || -L $path || -e $path.commit || -L $path.commit ||
			-e $path.sha256 || -L $path.sha256 ]]; then
			continue
		fi
		missing_count=$((missing_count + 1))
		if [[ $platform == darwin-arm64 && $(uname -sm) != 'Darwin arm64' ]]; then
			die "Build $path on Apple Silicon and copy it, its .sha256 and its .commit here."
		fi
	done
	if ((missing_count == ${#files[@]})); then
		missing_platforms+=("$platform")
	elif ((missing_count)); then
		die "Incomplete set for $platform; inspect it before running make package PLATFORMS=$platform."
	fi
done
if ((${#missing_platforms[@]})); then
	PLATFORMS="${missing_platforms[*]}" ./scripts/package.sh
fi
work=$(mktemp -d "$PWD/target/publish.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
assets=()
for file in "${artifacts[@]}"; do
	for name in "$file" "$file.sha256" "$file.commit"; do
		src=target/artifacts/$name
		[[ -s $src && -f $src && ! -L $src ]] || die "Missing or invalid $src; run make package."
		cp "$src" "$work/"
		assets+=("$name")
	done
	printf '%s\n' "$commit" | cmp -s - "$work/$file.commit" || die "Wrong commit: $file"
done
(cd "$work" && shasum -a 256 "${assets[@]}") > "$work/checksums"
while IFS= read -r checksum; do
	file=${checksum#*  }
	case "$file" in
		*.sha256|*.commit) continue ;;
	esac
	printf '%s\n' "$checksum" | cmp -s - "$work/$file.sha256" || die "Wrong checksum: $file"
done < "$work/checksums"
jq -Rn '
	[inputs | split("  ") | {key: .[1], value: ("sha256:" + .[0])}] | from_entries
' < "$work/checksums" > "$work/expected.json"

check_tag() {
	local remote
	remote=$("$GH" api "repos/$GH_REPO/git/ref/tags/$version" --jq .object.sha)
	[[ $remote == "$tag" ]] || die "GitHub tag $version differs from the signed local tag."
}

release_id() {
	"$GH" release view "$version" --repo "$GH_REPO" --json databaseId --jq .databaseId
}

check_draft() {
	"$GH" api "repos/$GH_REPO/releases/$id" | jq -er \
		--arg version "$version" --slurpfile expected "$work/expected.json" '
		if .tag_name != $version or .draft != true or .prerelease != false then
			error("expected a draft for " + $version)
		elif any(.assets[]; .state != "uploaded" or .digest == null or
												.digest != $expected[0][.name]) then
			error("unexpected, incomplete or mismatched release asset")
		else ($expected[0] | keys) - [.assets[].name] end
	' > "$work/missing.json"
}

check_tag
if ! id=$(release_id 2> "$work/error"); then
	[[ $(<"$work/error") == 'release not found' ]] || die "$(<"$work/error")"
	git for-each-ref --format='%(contents:subject)%0a%0a%(contents:body)' \
		"$ref" > "$work/notes"
	"$GH" release create "$version" --repo "$GH_REPO" --verify-tag --draft \
		--notes-file "$work/notes" --title "tpm2-library $version"
	id=$(release_id)
fi
[[ $id =~ ^[0-9]+$ ]] || die 'Invalid GitHub release ID.'
check_draft
missing=$(jq -r '.[]' "$work/missing.json")
if [[ -n $missing ]]; then
	upload=()
	while IFS= read -r name; do upload+=("$work/$name"); done <<< "$missing"
	"$GH" release upload "$version" --repo "$GH_REPO" "${upload[@]}"
	check_draft
	jq -e 'length == 0' "$work/missing.json" >/dev/null || die 'Incomplete draft; rerun make publish.'
fi
check_tag
"$GH" api --method PATCH "repos/$GH_REPO/releases/$id" -F draft=false --jq .html_url
