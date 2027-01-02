---
title: How-to guides
description: Task-oriented guides for signing, publishing and decryption with sigillum, covering OpenPGP manifests, minisign artefacts, container images, key generation, trust-anchor publication and encrypted vulnerability reports.
tags: [how-to, signing, keys, publishing]
---

# How-to guides

Task-oriented guides. Each one walks through a single concrete task and assumes
you already know the basics. Start with
[Sign and verify your first release](../tutorials/sign-and-verify-your-first-release.md)
if you do not.

## Receiving encrypted reports

- **[Receive an encrypted report](receive-an-encrypted-report.md)**: publish a
  KMS-backed certificate, advertise it in `security.txt`, and read what
  researchers send you.

## The OpenPGP lane: signing checksum manifests

- **[Sign a release artefact](sign-a-release-artefact.md)**: produce a detached
  OpenPGP signature with the AWS KMS or local PEM backend, dual-sign during a
  key rotation, and wire it into GitLab CI with AWS OIDC.
- **[Generate or mint a signing key](generate-or-mint-a-signing-key.md)**:
  generate a fresh keypair locally, or mint an OpenPGP public key from a signer
  that already exists in KMS.
- **[Publish a WKD tree](publish-a-wkd-tree.md)**: serve your public keys from
  your own domain, so verifiers can check the copy embedded in a tool against
  one served from somewhere else.

## The minisign lane: signing release artefacts

- **[Sign an artefact for Rust consumers](sign-an-artefact-for-rust-consumers.md)**:
  produce a `.minisig` artefact signature, emit the public key cargo-binstall
  and rtb-update pin, and publish it into a keys site with a manifest.

## Running a TUF repository

- **[Hold a root ceremony](hold-a-root-ceremony.md)**: make the offline keys, say
  who may sign each product's releases, and replace a key that is lost or stolen.
- **[Publish releases without a notary](publish-releases-without-a-notary.md)**: sign,
  approve and publish each release from your pipeline, and keep the repository from
  expiring.

## Rotating release keys

- **[Issue a rotation manifest](issue-a-rotation-manifest.md)**: tell installed
  binaries to trust a new release key or stop trusting a compromised one, in a
  project that already has a rotation authority key.

## Plugins

- **[Revoke a plugin](revoke-a-plugin.md)**: sign a revocation list, so that
  installed copies of a tool stop running a bad plugin, then publish it and check
  it arrived.
- **[Plugin revocation runbook template](plugin-revocation-runbook.md)**: the
  page to fill in for your own tool before its first plugin ships.

## Checking a release

- **[Rebuild a sigillum release](rebuild-a-release.md)**: build a tagged release
  from source and check the published binaries are byte-identical to yours.

## Container images

- **[Sign a container image](sign-a-container-image.md)**: sign an image by
  digest, push the signature in the forms cosign verifies, and check it with
  `cosign verify`, locally or in GitLab CI with an AWS KMS key.

## Which lane do I need?

Both, if you publish a checksum manifest *and* downloadable artefacts. They use
different key algorithms (RSA for OpenPGP, Ed25519 for minisign), and one key
cannot serve both, so a project doing both runs two keys.

The [CLI reference](../reference/cli/index.md#which-key-algorithm-do-i-need)
has the compatibility table, and
[What sigillum does not do](../explanation/what-sigillum-does-not-do.md)
explains why the two cannot be merged.
