#!/usr/bin/env bash
# Check that a release build of HEAD reproduces: built from a clone at one path,
# then rebuilt from a clone at another path after a later version tag exists,
# the binaries must be byte-identical. The second build also has a zensical on
# PATH. Both broke it once (sigillum#33): the embedded changelog read every tag
# in the repository, and go generate embedded a docs site when zensical was
# found.
#
# Usage: scripts/check-reproducible.sh
#
# It builds for the host's platform only. goreleaser's --single-target takes the
# target from GOOS and GOARCH, and the before hooks inherit them, so another
# target makes go generate build its helpers for a platform that cannot run them.
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
work=$(mktemp -d "${TMPDIR:-/tmp}/sigillum-repro.XXXXXX")
trap 'rm -rf "$work"' EXIT

git clone --quiet --bare "$repo" "$work/origin.git"
git -C "$work/origin.git" tag v99.0.0 "$(git -C "$repo" rev-parse HEAD)"

mkdir "$work/bin"
printf '#!/bin/sh\nmkdir -p site && echo stub > site/index.html\n' >"$work/bin/zensical"
chmod +x "$work/bin/zensical"

build() {
	# --no-local and --single-branch fetch only the tags the release's own
	# history reaches, as the how-to's rebuild does.
	git clone --quiet --no-local --single-branch --branch v99.0.0 "file://$work/origin.git" "$work/$1" 2>/dev/null
	(cd "$work/$1" && PATH="$2" goreleaser build --clean --single-target >"$work/$1.log" 2>&1) || {
		cat "$work/$1.log" >&2
		exit 1
	}
	find "$work/$1/dist" -type f -name 'sigillum*' ! -name '*.json' | head -1
}

first=$(build first "$PATH")

later=$(git -C "$work/origin.git" -c user.name=check -c user.email=check@invalid \
	commit-tree 'v99.0.0^{tree}' -p v99.0.0 -m 'feat: a later release')
git -C "$work/origin.git" tag v99.0.1 "$later"

second=$(build second-at-another-path "$work/bin:$PATH")

if cmp "$first" "$second"; then
	echo "reproducible: the host-platform binaries are byte-identical"
else
	echo "NOT reproducible: the host-platform binaries differ" >&2
	exit 1
fi
