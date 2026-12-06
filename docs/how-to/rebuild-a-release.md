---
title: Rebuild a sigillum release
description: "Rebuild a tagged sigillum release from source and check that the published linux and windows binaries are byte-identical to yours, and how to compare the notarised darwin binaries."
date: 2026-12-06
tags: [how-to, release, reproducible-builds, verification]
authors: [Matt Cockayne <matt@phpboyscout.uk>]
---

# Rebuild a sigillum release

A sigillum release's linux and windows binaries are reproducible: the same tag built with the same Go toolchain gives
the same bytes, wherever it is checked out. The darwin binaries are notarised after the build, so they are compared
differently (below). A checked signature tells you who published a binary. Rebuilding it tells you the binary came from the
tagged source.

## Before you start

You need git, [GoReleaser](https://goreleaser.com) v2, and the published binary you want to check, unpacked from its
release archive. Releases before this guide was published were built without the settings below and do not reproduce.

## Use the toolchain the release was built with

The binary records the Go version that built it:

```sh
go version -m ./sigillum | head -1
```

Build with exactly that version, for example `GOTOOLCHAIN=go1.27.4`. A different Go version gives different bytes.

## Rebuild and compare

```sh
git clone --single-branch --branch vX.Y.Z https://gitlab.com/phpboyscout/sigillum.git
cd sigillum
GOTOOLCHAIN=go1.27.4 goreleaser build --clean
cmp dist/sigillum_linux_amd64_v1/sigillum /path/to/published/sigillum
```

Clone the tag on its own, as above, rather than checking it out in a full clone. The build embeds a changelog
generated from the version tags it can see. A single-branch clone of a tag fetches only the tags in that release's
own history, which is what the release build saw. A full clone made after a later release also fetches the later
tags, and the changelog, and so the binary, comes out different.

`cmp` prints nothing when the files match. The build directories under `dist/` are named by platform, so compare
each published binary with its own.

Leave `GOFLAGS` and `CGO_ENABLED` unset. The release configuration sets everything the build needs: `-trimpath`, so no
local path reaches the binary, the commit date in place of the build date, and the commit time on each file. It also
removes the documentation site that `go generate` builds when `zensical` is on your PATH, because the release build
embeds none.

## The darwin binaries

The darwin binaries are signed and notarised by Apple after they are built, and the signature is written into the
binary. So a rebuild never matches them byte for byte. On a Mac, strip the signature from a copy of the published
binary and compare that:

```sh
cp /path/to/published/sigillum ./published-unsigned
codesign --remove-signature ./published-unsigned
cmp dist/sigillum_darwin_arm64_v8.0/sigillum ./published-unsigned
```

Removing a signature is not guaranteed to give back the exact bytes Apple signed, so a darwin mismatch after
stripping is not on its own a sign of tampering. Without a Mac, or when the darwin comparison differs, rely on the
linux and windows binaries. They are built from the same source in the same run.
