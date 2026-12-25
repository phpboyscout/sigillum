---
title: Which signing tool?
description: How sigillum compares with pgpkms, kmspgp, relic, cosign and minisign for signing releases with AWS KMS, OpenPGP, minisign or cosign formats, and when to choose one of them instead.
date: 2026-12-25
tags: [explanation, comparison, signing, openpgp, aws-kms, minisign, cosign]
authors: [Matt Cockayne <matt@phpboyscout.uk>]
---

# Which signing tool?

Choose sigillum if you sign release files or container images in a pipeline, with
keys in AWS KMS, and want one binary for OpenPGP, minisign and cosign formats.
Choose another tool for these jobs:

| You need | Choose |
|---|---|
| Signed RPM, DEB, Windows, Java, Apple or Android packages | [relic](#relic) |
| Image signing without a key to look after, or a public log of signatures | [cosign](#cosign) |
| Signing and verifying files, with no cloud account | [minisign](#minisign) |
| A post-quantum signature on a file | [minisign](#minisign) |
| Clear-signed text, or OpenPGP from an ECDSA key in KMS | [pgpkms](#pgpkms) |
| OpenPGP from a key in Google Cloud KMS | [pgpkms](#pgpkms) (the Python one) or [relic](#relic) |
| Git commits signed by a key in KMS | [kmspgp](#kmspgp) |

We checked this page on **25 December 2026**, against the versions named below.
It comes from each project's own source and documentation. We did not run the
other tools.

## Side by side

| | Signs | Keys | Verifies |
|---|---|---|---|
| **sigillum** | OpenPGP detached, minisign, cosign image formats | AWS KMS, key files | [No](what-sigillum-does-not-do.md#there-is-no-sigillum-verify-command) |
| **[pgpkms](https://github.com/VinnterAB/pgpkms/blob/v0.4.0/README.md)** v0.4.0 | OpenPGP detached and clear-signed | AWS KMS | [No](https://github.com/VinnterAB/pgpkms/blob/v0.4.0/cmd/opts.go) |
| **[kmspgp](https://github.com/hf/kmspgp/blob/v1.1.0/README.md)** v1.1.0 | OpenPGP, including Git commits and tags | AWS KMS | [Passes it to `gpg`](https://github.com/hf/kmspgp/blob/v1.1.0/src/main/kotlin/me/stojan/kmspgp/cli/GPG.kt) |
| **[relic](https://github.com/sassoftware/relic/blob/v8.3.1/README.md)** v8.3.1 | OS packages, and OpenPGP detached, inline and clear-signed | AWS, Azure, Google Cloud, PKCS#11, OpenPGP cards, key files | [Yes](https://github.com/sassoftware/relic/blob/v8.3.1/README.md) |
| **[cosign](https://github.com/sigstore/cosign/blob/v3.1.7/README.md)** v3.1.7 | Container images, files, attestations | None needed, or [AWS, Azure, Google Cloud, Vault](https://github.com/sigstore/cosign/blob/v3.1.7/doc/cosign_sign-blob.md), key files, hardware keys | [Yes](https://github.com/sigstore/cosign/blob/v3.1.7/README.md) |
| **[minisign](https://github.com/jedisct1/minisign/blob/2.0.1/README.md)** 2.0.1 | Files, in its own format | Key files | [Yes](https://github.com/jedisct1/minisign/blob/2.0.1/README.md) |

What each accepts from AWS KMS:

| | RSA | ECDSA | Ed25519 |
|---|---|---|---|
| **[sigillum](../reference/cli/sign.md)** | OpenPGP and images | Images only, P-256 | minisign and images |
| **[pgpkms](https://github.com/VinnterAB/pgpkms/blob/v0.4.0/pgp/pgp.go#L49)** | Yes | Yes | No |
| **[kmspgp](https://github.com/hf/kmspgp/blob/v1.1.0/src/main/kotlin/me/stojan/kmspgp/crypto/PGP.kt)** | Yes | Yes | No |
| **[relic](https://github.com/sassoftware/relic/blob/v8.3.1/token/awstoken/token.go)** | Yes | [Not for OpenPGP](https://github.com/sassoftware/relic/blob/v8.3.1/README.md) | No |
| **[cosign](https://github.com/sigstore/sigstore/blob/v1.11.4/pkg/signature/kms/aws/signer.go#L33)** | Yes | Yes | No |

minisign has [no KMS support](https://github.com/jedisct1/minisign/tree/2.0.1/src).

## pgpkms

Two unrelated projects use this name:

- [VinnterAB/pgpkms](https://github.com/VinnterAB/pgpkms) is written in Go and
  copies the `gpg` command line. Choose it to stand in for `gpg` in a tool that
  calls it, for clear-signed text, or for an ECDSA key. sigillum's OpenPGP
  signatures need an RSA key.
- [paritytech/pgpkms](https://github.com/paritytech/pgpkms) is written in Python,
  recovered from [an older package](https://pypi.org/project/pgpkms/) of the same
  name. Choose it for RSA keys in
  [Google Cloud KMS](https://github.com/paritytech/pgpkms/blob/v1.5.0/README.md),
  or to sign a Debian repository with
  [reprepro](https://github.com/paritytech/pgpkms/blob/v1.5.0/docs/DETAILED_README.md).

## kmspgp

[kmspgp](https://github.com/hf/kmspgp) can replace `gpg` in Git, so a key in KMS
signs your commits and tags. sigillum can't. The
[last release](https://github.com/hf/kmspgp/releases/tag/v1.1.0) was in October
2024. [A fork](https://github.com/smartcontractkit/kmspgp) had a release in
September 2025.

## relic

[relic](https://github.com/sassoftware/relic) puts the signature inside the
package, where the operating system or package manager looks for it: RPM, DEB,
Windows installers, JAR, macOS and Android packages. It verifies those too, and
can run as a central signing server. sigillum does none of that. relic has
[no minisign support](https://github.com/sassoftware/relic/tree/v8.3.1/signers).

## cosign

[cosign](https://github.com/sigstore/cosign) can sign with your identity in place
of a key, and records the signature in a public log. It also signs attestations
and verifies what it signs.

`sigillum sign image` writes signatures that `cosign verify --key` accepts, and
sends nothing to a log. It suits a pipeline that already signs its files with
sigillum. If images are all you sign, use cosign.

## minisign

[minisign](https://github.com/jedisct1/minisign) signs and verifies files with a
key file. sigillum writes the same Ed25519 signatures from a key in AWS KMS, and
your users verify them with minisign.

**From minisign 2.0.0 (December 2026), new keys use SLH-DSA**, a post-quantum
algorithm, unless you
[ask for Ed25519 with `minisign -G -E`](https://github.com/jedisct1/minisign/blob/2.0.1/README.md).
sigillum produces Ed25519 signatures only. The
[2.0.0 release notes](https://github.com/jedisct1/minisign/releases/tag/2.0.0) say
existing keys and signatures work as before, so minisign 2 still verifies them.
Minisign 0.12 and earlier can't verify SLH-DSA signatures.

If you need file signatures that hold up against a quantum computer, use minisign
itself.

## What sigillum adds

- **Both file formats and images from one binary**, with the private keys in AWS
  KMS. Each format
  [needs its own key](what-sigillum-does-not-do.md#one-key-cannot-serve-both-signature-formats).
- **Publishing the public half:** a
  [Web Key Directory](../how-to/publish-a-wkd-tree.md) that `gpg` can look up.
- **Encrypted security reports:** a certificate for people to encrypt to, and
  `decrypt` to read what they send.

The rest of its limits are in
[What sigillum does not do](what-sigillum-does-not-do.md).
