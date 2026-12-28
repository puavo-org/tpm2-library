#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

source "$(dirname -- "$0")/common.sh"

GH=${GH:-gh}
canonical_repo=puavo-org/tpm2-library
GH_REPO=${GH_REPO:-$canonical_repo}
export GH_HOST=github.com
CARGO=${CARGO:-cargo}

for tool in git shasum cmp mktemp jq "$GH" "$CARGO"; do
	require_command "$tool"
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
git merge-base --is-ancestor "$commit" HEAD || die "HEAD must contain tag $version."

require_tagged_head() {
	[[ $commit == "$(git rev-parse HEAD)" ]] || die "Check out tag $version first."
}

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
	require_tagged_head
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

check_release() {
	"$GH" api "repos/$GH_REPO/releases/$id" | jq -e \
		--arg version "$version" --arg mode "$1" --slurpfile expected "$work/expected.json" '
		($expected[0] | keys) as $names |
		if .tag_name != $version or .prerelease != false then
			error("expected a non-prerelease for " + $version)
		elif (.assets | type) != "array" or any(.assets[];
			.state != "uploaded" or .digest == null or .digest != $expected[0][.name]) then
			error("unexpected, incomplete or mismatched release asset")
		elif .draft == true then {draft, missing: ($names - [.assets[].name])}
		elif .draft != false or $mode != "existing" then
			error("expected a draft for " + $version)
		elif ([.assets[].name] | sort) != $names then
			error("public release assets do not match the local packages")
		else {draft} end
	' > "$work/release.json"
}

check_latest() {
	local latest
	latest=$("$GH" api "repos/$GH_REPO/releases/latest" --jq .id)
	[[ $latest == "$id" ]] || die "Release $version is not the latest stable release."
}

publish_site() {
	local site=tcg-tpm/tcg-tpm.github.io run result file retries=60
	local files=(.nojekyll index.html styles.css tpm2cd.1.html tpm2sh.1.html)
	[[ $GH_REPO == "$canonical_repo" ]] || die "Cannot publish the TPM site from $GH_REPO."
	check_latest
	printf 'Waiting for the site workflow for %s.\n' "$version"
	while :; do
		run=$("$GH" run list --repo "$GH_REPO" --workflow publish-site.yml --event release \
			--branch "$version" --commit "$commit" --limit 1 --json databaseId,conclusion \
			--jq '.[] | [.databaseId, .conclusion // ""] | @tsv')
		read -r run result <<< "$run"
		if [[ -n $run ]]; then
			[[ $run =~ ^[0-9]+$ ]] || die 'Invalid site workflow run ID.'
			[[ -n $result ]] && break
		fi
		((retries--)) || die "Timed out waiting for the site workflow for $version."
		sleep 10
	done
	case $result in
		success) printf 'Site already published for %s.\n' "$version"; return ;;
		failure) ;;
		*) die "Check https://github.com/$GH_REPO/actions/runs/$run before retrying." ;;
	esac
	"$GH" run view "$run" --repo "$GH_REPO" --json jobs | jq -e '
		any(.jobs[]; .name == "build" and .conclusion == "success") and
		any(.jobs[]; .name == "publish" and .conclusion == "failure")
	' >/dev/null || die "No successful site build with a failed deployment for $version."

	printf 'Recovering %s from run %s using local Git access to %s.\n' "$version" "$run" "$site"
	"$GH" run download "$run" --repo "$GH_REPO" --name site --dir "$work/dist"
	for file in "${files[@]}"; do
		[[ -f $work/dist/$file && ! -L $work/dist/$file ]] || die "Invalid site file: $file"
		[[ $file == .nojekyll || -s $work/dist/$file ]] || die "Empty site file: $file"
	done
	"$GH" repo clone "$site" "$work/site" -- --depth 1 --branch main
	git -C "$work/site" rm -q --ignore-unmatch -- "${files[@]}"
	cp "${files[@]/#/$work/dist/}" "$work/site/"
	git -C "$work/site" add -- "${files[@]}"
	if ! git -C "$work/site" diff --cached --quiet; then
		git -C "$work/site" commit -s -m "site: Publish tcg-tpm.github.io for release $version"
		check_tag
		check_latest
		git -C "$work/site" push origin HEAD:refs/heads/main
	fi
}

check_tag
mode=existing
if ! id=$(release_id 2> "$work/error"); then
	[[ $(<"$work/error") == 'release not found' ]] || die "$(<"$work/error")"
	require_tagged_head
	mode=draft
	git for-each-ref --format='%(contents:subject)%0a%0a%(contents:body)' \
		"$ref" > "$work/notes"
	"$GH" release create "$version" --repo "$GH_REPO" --verify-tag --draft \
		--notes-file "$work/notes" --title "tpm2-library $version"
	id=$(release_id)
fi
[[ $id =~ ^[0-9]+$ ]] || die 'Invalid GitHub release ID.'
check_release "$mode"
if jq -e '.draft == false' "$work/release.json" >/dev/null; then
	publish_site
	exit 0
fi

require_tagged_head
missing=$(jq -r '.missing[]' "$work/release.json")
if [[ -n $missing ]]; then
	upload=()
	while IFS= read -r name; do upload+=("$work/$name"); done <<< "$missing"
	"$GH" release upload "$version" --repo "$GH_REPO" "${upload[@]}"
	check_release draft
	jq -e '.missing | length == 0' "$work/release.json" >/dev/null || die 'Incomplete draft; rerun make publish.'
fi
check_tag
require_tagged_head
"$GH" api --method PATCH "repos/$GH_REPO/releases/$id" -F draft=false --jq .html_url

if [[ $GH_REPO == "$canonical_repo" ]]; then
	check_release existing
	jq -e '.draft == false' "$work/release.json" >/dev/null || die "Release $version is still a draft."
	publish_site
fi
