# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jarkko Sakkinen
# shellcheck shell=bash

# Keep the package and publish manifests in the same order.
defaults='linux-arm64 linux-x64 win32-arm64 win32-x64'
if [[ ${1:-} == publish || $(uname -sm) == 'Darwin arm64' ]]; then
	defaults="darwin-arm64 $defaults"
fi
read -r -a platforms <<< "${PLATFORMS:-$defaults}"
if [[ ${#platforms[@]} == 0 || ${PLATFORMS:-} == *$'\n'* ]]; then
	echo 'Expected a space-separated list of platforms.' >&2
	exit 1
fi
artifacts=()
for platform in "${platforms[@]}"; do
	case $platform in
		linux-arm64|linux-x64) suffix=AppImage ;;
		win32-arm64|win32-x64) suffix=zip ;;
		darwin-arm64) suffix=tar.gz ;;
		*) echo "Unknown platform: $platform" >&2; exit 1 ;;
	esac
	file=tpm2sh-$platform.$suffix
	if [[ " ${artifacts[*]:-} " == *" $file "* ]]; then
		echo "Duplicate platform: $platform" >&2
		exit 1
	fi
	artifacts+=("$file")
done
