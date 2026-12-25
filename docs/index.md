---
title: sigillum
description: Sign release artefacts and read encrypted vulnerability reports from the command line, with the private key in AWS KMS or a local file.
tags: [overview, introduction, signing, encryption]
hide:
  - navigation
---

<div class="hero">
  <div class="hero-mark">
    <img src="images/branding/logo_transparent.svg" alt="">
  </div>
  <div class="hero-body">
    <h1 class="hero-title">sigillum</h1>
    <p class="hero-tagline">Keys you hold. Keys you cannot read.</p>
    <p class="hero-description">
      An open source command-line tool for maintainers who sign releases. It
      makes OpenPGP signatures that GPG accepts, minisign signatures, and
      container image signatures that cosign accepts. It also reads the
      encrypted vulnerability reports researchers send to your security contact.
      The private key stays in AWS KMS or a local PEM file, and your project can
      be written in any language.
    </p>
    <div class="install-box">
      <span class="install-command">go install gitlab.com/phpboyscout/sigillum/cmd/sigillum@latest</span>
      <button class="install-copy" type="button" title="Copy to clipboard">copy</button>
    </div>
    <div class="hero-buttons">
      <a href="tutorials/sign-and-verify-your-first-release/" class="btn btn-primary">Get started</a>
      <a href="how-to/" class="btn btn-secondary">How-to guides</a>
    </div>
  </div>
</div>

<div class="cap-grid">
  <div class="cap">
    <h3>Sign</h3>
    <p>Turn any file into a detached signature: armored OpenPGP for checksum manifests, minisign for release artefacts. Sign a container image by digest in the forms cosign verifies. The key stays in the backend; only a digest is ever sent to it.</p>
  </div>
  <div class="cap">
    <h3>Mint</h3>
    <p>Build a real OpenPGP public key from a signer you already have, including an AWS KMS key that cannot export its private half.</p>
  </div>
  <div class="cap">
    <h3>Generate</h3>
    <p>Create a fresh Ed25519 or RSA keypair locally, when a hosted key is more ceremony than the job needs.</p>
  </div>
  <div class="cap">
    <h3>Decrypt</h3>
    <p>Read a vulnerability report encrypted to your published certificate. One <code>kms:DeriveSharedSecret</code> call does the only secret work; no private key exists in the process.</p>
  </div>
  <div class="cap">
    <h3>Certify</h3>
    <p>Assemble a publishable OpenPGP certificate whose primary and encryption subkey are both KMS keys, with both signatures made inside the service.</p>
  </div>
  <div class="cap">
    <h3>Publish</h3>
    <p>Lay out a Web Key Directory tree and a minisign keys site, so verifiers fetch your keys from your own domain rather than from whoever hosts your code.</p>
  </div>
</div>

## Why a separate tool

The signing commands began life inside [go-tool-base](https://gtb.phpboyscout.uk),
which is both a library and a CLI and could therefore carry both. That works
until something wants the *commands* without the framework: it ends up depending
on the whole of gtb, which depends on the signing module, and the dependency
graph stops being a graph.

sigillum is the leaf that resolves it. It is a CLI over
[`go/signing`](https://signing.go.phpboyscout.uk) that depends on the framework
and is depended on by nothing. It owns `sign` and `keys` and mounts them at the
top level, so a release pipeline that is not Go, and was never built with gtb,
can still use them. The two commands
sigillum adds of its own, `decrypt` and `certificate`, cover the other job a
project's keys do: receiving encrypted vulnerability reports.

## Sign a file in one command

```bash
sigillum sign \
    --backend aws-kms \
    --kms-region eu-west-2 \
    --key-id alias/release-signing-v1 \
    --public-key release.asc \
    checksums.txt
```

That writes `checksums.txt.sig`, an armored detached signature that `gpg --verify`
(and every other modern OpenPGP implementation) accepts. Swap `--backend aws-kms`
for `--backend local --key-id ./release.pem` to sign with an on-disk key instead.

## Read an encrypted report in one command

```bash
sigillum decrypt \
    --backend aws-kms \
    --certificate security-contact.asc \
    --key alias/security-contact-v1-encrypt \
    report.asc
```

A researcher fetched that certificate from your `security.txt`, encrypted their
report to it, and opened a confidential ticket. Opening it needs exactly one
call to your key service. The derivation, the key unwrap and the body
decryption all happen locally. See
[Receive an encrypted report](how-to/receive-an-encrypted-report.md).

## How do I verify a signature?

Not with sigillum. It signs, and there is no `sigillum verify`. Use
`gpg --verify` for OpenPGP signatures, `minisign -Vm` for `.minisig` artefact
signatures and `cosign verify --key` for image signatures, or let the consumers
do it: cargo-binstall and rtb-update both
verify before installing. The reasoning, and the rest of the limits, are in
[What sigillum does not do](explanation/what-sigillum-does-not-do.md). If you
need something else, see [Which signing tool?](explanation/which-signing-tool.md).

## Architecture at a glance

All signing logic lives upstream. sigillum owns the commands, ships the
backends, and owns one piece of real work: reading an OpenPGP message for
`decrypt`, which nothing upstream does.

```
sigillum  (this CLI: owns the commands, ships the backends)
   │
   ├─ sign, keys   →  go/signing            backend registry, key files, public-key site
   │                  go/signing-openpgp    OpenPGP signatures, WKD, verification
   │                  go/signing-minisign   minisign signatures
   │                  go/signing-trust      the rotation manifest
   ├─ sign image   →  go/signing-sigstore   cosign signature + Sigstore bundle
   │       ├─ go/signing-aws-kms   AWS KMS backend   (blank-imported)
   │       └─ go/signing/local     local PEM backend (blank-imported)
   │
   ├─ decrypt      →  internal/openpgp (message reading)  →  go/encryption
   └─ certificate  →  go/encryption   certificate assembly, key derivation, key unwrap
           ├─ go/encryption-aws-kms   AWS KMS backend   (blank-imported)
           └─ go/encryption/local     local PEM backend (blank-imported)
```

- **`go/signing`** holds the backend registry and the key-file handling.
- **`go/signing-openpgp`** and **`go/signing-minisign`** make and check the
  signatures, and **`go/signing-trust`** the key-rotation manifest.
- **`go/signing-sigstore`** signs container images in cosign's formats.
- **`go/encryption`** holds the certificate assembler and parser and the
  cryptographic steps of decryption.
- **sigillum** owns `sign`, `keys`, `decrypt` and `certificate`, attaches them
  to its root and blank-imports the backends
  it ships (AWS KMS and local PEM, on each side). Which backends are compiled in
  is a build-time decision: a regulated build can drop a blank import and
  rebuild.

See [Explanation](explanation/index.md) for why this is a separate tool and how
the backend model works.

## Where to go next

The documentation follows the [Diátaxis](https://diataxis.fr/) framework:

- **[Tutorials](tutorials/index.md)**: install, generate a key, sign a file and
  verify it, start to finish.
- **[How-to guides](how-to/index.md)**: sign a release artefact, sign an
  artefact for Rust consumers, sign a container image, generate or mint a
  signing key, publish a WKD tree, receive an encrypted report.
- **[Reference](reference/index.md)**: every command, flag, default,
  configuration key and failure mode.
- **[Explanation](explanation/index.md)**: the architecture, the reasoning
  behind it, and [what sigillum does not
  do](explanation/what-sigillum-does-not-do.md).

## Further reading

The blog carries a curated route through this subject: **[Signing your releases](https://phpboyscout.uk/topics/signing/)** collects
everything written about it, ordered so you can start at the beginning rather
than newest-first.

!!! tip "Ask phpbotscout"

    ![phpbotscout](https://phpboyscout.uk/images/projects/logo-phpbotscout.png){ width="84" align=left style="border-radius:10px;margin-right:1rem" }

    He answers questions about the projects over on the Discord, citing the docs
    where they already cover it, and offering to raise an issue where they don't.
    Bring a bug, an idea, or a questionable engineering decision.

    [Join the Discord](https://discord.gg/mQzGbmGyzZ){ .md-button .md-button--primary }
