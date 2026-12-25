---
title: Sign a release artefact
description: "Sign a release file with sigillum: an ASCII-armored OpenPGP detached signature from an AWS KMS key (production) or a local PEM key (development), verified with gpg."
date: 2026-07-28
tags: [how-to, signing, kms, openpgp, release]
authors: [Matt Cockayne <matt@phpboyscout.uk>]
---

# Sign a release artefact

Sign a checksum manifest with an RSA key held in AWS KMS:

```bash
sigillum sign \
    --backend aws-kms \
    --kms-region eu-west-2 \
    --key-id alias/release-signing-v1 \
    --public-key release.asc \
    --output checksums.txt.sig \
    checksums.txt
```

That writes `checksums.txt.sig`, an ASCII-armored OpenPGP **detached** signature
that `gpg --verify` accepts. The private key never leaves the backend: signing
is one round-trip to the KMS (or a read of the local PEM) through the
`crypto.Signer` interface.

sigillum ships two backends: **`aws-kms`** (production, the key stays in KMS) and
**`local`** (development / air-gapped, an on-disk PEM key). This guide covers
both, plus verification.

This guide covers the **OpenPGP** lane only, which is RSA-only. For the minisign
lane that cargo-binstall and rtb-update verify, see
[Sign an artefact for Rust consumers](sign-an-artefact-for-rust-consumers.md).

## Prerequisites

- sigillum installed (see
  [Sign and verify your first release](../tutorials/sign-and-verify-your-first-release.md)).
- The **public-key file** (`release.asc`) that corresponds to the signing key,
  already produced by [`keys mint`](generate-or-mint-a-signing-key.md) or
  `keys generate`. `sigillum sign` reads the signing identity (creation time,
  UID, fingerprint) from this file and refuses to proceed if the backend's
  public half does not match it.
- For the `aws-kms` backend: AWS credentials in the standard SDK chain. In a
  local terminal, a configured profile (`AWS_PROFILE`) or
  `eval "$(aws configure export-credentials --format env)"` does it. In CI it
  means OIDC web identity (see below).

## Sign with AWS KMS (production)

The command at the top of this page is the production form. Its flags:

- `--key-id` is the KMS key ID, ARN, or **alias**. Prefer an alias: it can be
  repointed at a new key without changing the pipeline.
- `--kms-region` is contributed by the AWS KMS backend, and is available on
  `sign`, `keys mint` and `keys minisign` because sigillum compiles that
  backend in.
- `--output` defaults to `<input>.sig` if omitted. `sign` refuses to write the
  signature over its own input. The guard compares cleaned paths and falls back
  to `os.SameFile`, so a different spelling of the same file (a symlink, an
  absolute or relative form) is still refused.

The INFO log line includes the public-key fingerprint so you can confirm it
matches your trust anchor before the `.sig` ships.

### Reproducible signatures

Pass `--created <rfc3339>` to pin the signature's creation timestamp. Two runs
over the same content with the same key and the same `--created` produce
**byte-identical** `.sig` files, which a reproduce-from-scratch (SLSA) chain
needs:

```bash
sigillum sign \
    --backend aws-kms \
    --kms-region eu-west-2 \
    --key-id alias/release-signing-v1 \
    --public-key release.asc \
    --created 2026-07-28T15:11:32Z \
    checksums.txt
```

Use a time after the key was made. An earlier one fails with
`signature time is before the key's creation time`.

## Sign with the `local` backend (development)

For development, tutorials, or air-gapped builds, sign with an on-disk PEM key:

```bash
sigillum keys generate --algorithm rsa --rsa-bits 4096 \
    --name "Test Signer" --email test@example.org \
    --output release.asc --private-output release.pem

sha256sum my-release-files/* > checksums.txt

sigillum sign \
    --backend local \
    --key-id ./release.pem \
    --public-key ./release.asc \
    checksums.txt
```

The `local` backend loads RSA, Ed25519 and ECDSA P-256 private keys from
unencrypted PEM files. Only the RSA ones are usable here, because OpenPGP
signing is RSA-only. An Ed25519 PEM fails with
`computing signature: DetachSign: ed25519.PublicKey: unsupported key type: a signer must hold an RSA key`.
That key belongs to the
[minisign lane](sign-an-artefact-for-rust-consumers.md), and an ECDSA one
[signs images](sign-a-container-image.md).

The backend does not decrypt encrypted PEMs. Protect
the key file with filesystem-level encryption (LUKS, `age`) or use the `aws-kms`
backend so the key never leaves KMS.

## Dual-sign during key rotation (`--append`)

During a key-rotation overlap window you can carry two signatures in one armored
file. Sign with the old key, then `--append` the new key's signature into the
**same** `--output` file:

```bash
sigillum sign --backend aws-kms --key-id alias/release-signing-v1 \
    --public-key v1.asc --output checksums.txt.sig checksums.txt

sigillum sign --backend aws-kms --key-id alias/release-signing-v2 \
    --public-key v2.asc --output checksums.txt.sig --append checksums.txt
```

The result is one armored block holding both signatures. If `--output` does not
exist yet, `--append` writes a file with one signature.

**`gpg --verify` exits with an error for anyone who has only one of the two
keys.** It prints `Good signature` for the key it has, then
`Can't check signature: No public key` for the other, and exits with status 2.
A script that checks the exit status rejects the release. So publish the new key
first, and tell people who verify with gpg to import both keys before you ship a
file signed twice.

When the overlap ends, stop signing with the old key but
[don't revoke it](publish-a-wkd-tree.md#per-rotation-re-deploy). That would break
the releases it signed.

The [`go/signing-openpgp/verify`](https://gitlab.com/phpboyscout/go/signing-openpgp)
library, which our tools use to update themselves, skips a signature from a key
it doesn't know. Either key is enough there, as long as every signature in the
file uses SHA-256 or stronger and there are no more than 16.

## Verify

`sigillum sign` produces what `gpg --verify` consumes. Import the published
public key into a clean keyring and verify:

```bash
TMPGNUPG=$(mktemp -d)
gpg --homedir "$TMPGNUPG" --import release.asc
gpg --homedir "$TMPGNUPG" --verify checksums.txt.sig checksums.txt
# Expect: "Good signature from <UID>" with the published fingerprint.
rm -rf "$TMPGNUPG"
```

The same output also verifies under any modern OpenPGP implementation and under
the in-tool verifier in `gitlab.com/phpboyscout/go/signing-openpgp/verify`, which
downstream tools use during self-update.

## CI integration: GitLab + AWS OIDC

sigillum has no OIDC code of its own. It reads whatever the AWS SDK default
credential chain provides. One way to fill that chain in CI is an assume-role
step that exports session credentials before `sigillum sign` runs:

```yaml
sign:
  id_tokens:
    AWS_WEB_IDENTITY_TOKEN:
      aud: sts.amazonaws.com
  variables:
    AWS_ROLE_ARN: arn:aws:iam::<account>:role/release-signing-v1-signer
  before_script:
    - |
      creds=$(aws sts assume-role-with-web-identity \
        --role-arn "$AWS_ROLE_ARN" \
        --role-session-name "release-${CI_COMMIT_TAG}" \
        --web-identity-token "$AWS_WEB_IDENTITY_TOKEN" \
        --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
        --output text)
      export AWS_ACCESS_KEY_ID=$(echo "$creds" | awk '{print $1}')
      export AWS_SECRET_ACCESS_KEY=$(echo "$creds" | awk '{print $2}')
      export AWS_SESSION_TOKEN=$(echo "$creds" | awk '{print $3}')
  script:
    - sigillum sign --backend aws-kms --kms-region eu-west-2
        --key-id alias/release-signing-v1
        --public-key release.asc checksums.txt
```

The default chain also understands web identity on its own: with `AWS_ROLE_ARN`
and `AWS_WEB_IDENTITY_TOKEN_FILE` (a path to the token, not the token) set, it
assumes the role without the `before_script`.

Neither form needs Go or gtb in the pipeline. The first one needs the AWS CLI.
Both need sigillum, which you can download with `curl`:

```bash
curl -sSfL https://pkg.phpboyscout.uk/sigillum/v0.8.2/sigillum_Linux_x86_64.tar.gz \
    | tar -xz sigillum
```

Pin the version you have checked, as in
[Check the download](../tutorials/sign-and-verify-your-first-release.md#check-the-download).
The links on the GitLab Releases page redirect through a web page, so `curl`
saves that page and not the archive.

## Related

- [Generate or mint a signing key](generate-or-mint-a-signing-key.md)
- [Publish a WKD tree](publish-a-wkd-tree.md)
- [Sign an artefact for Rust consumers](sign-an-artefact-for-rust-consumers.md)
- [`sign` command reference](../reference/cli/sign.md): every flag, default and
  refused combination
- [Architecture](../explanation/components/index.md)
- [What sigillum does not do](../explanation/what-sigillum-does-not-do.md)
