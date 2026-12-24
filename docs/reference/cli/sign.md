---
title: sign command
description: Reference for `sigillum sign` and `sigillum sign image`, with every flag, its default, which signature format it belongs to, and the exact error each wrong combination produces.
date: 2026-08-02
tags: [reference, commands, sign, signing, openpgp, minisign, cosign, container-images]
authors: [Matt Cockayne <matt@phpboyscout.uk>]
---

# `sign` command

`sigillum sign <input-file>` produces a **detached** signature for exactly one
file using a configured signing backend, in one of two formats:

| `--format` | Output | Key algorithm | For |
|---|---|---|---|
| `openpgp` (default) | `<input>.sig` | RSA only | checksum manifests, verified by `gpg` and gtb-derived tools |
| `minisign` | `<input>.minisig` | Ed25519 only | release artefacts, verified by cargo-binstall and rtb-update |

The private key never leaves the backend: signing is one round-trip via
`crypto.Signer`. The signature is written next to the input unless `--output`
says otherwise.

To sign a container image instead, see [`sign image`](#sign-image). Because
`image` is a subcommand, a file literally named `image` has to be signed as
`./image`.

## Usage

```bash
sigillum sign <input-file> [flags]
```

Exactly one input file. Zero or two arguments fails with
`accepts 1 arg(s), received 0` before any flag is looked at.

## Flags for both formats

| Flag | Default | Description |
|------|---------|-------------|
| `--backend` | *(required)* | Signing backend name. Compiled in: `aws-kms`, `local`. An unknown name fails with the available list. |
| `--key-id` | *(required)* | Backend-specific key identifier. For `aws-kms`: a KMS key ID, ARN or alias. For `local`: a PEM file path. |
| `--format` | `openpgp` | `openpgp` or `minisign`. Anything else fails with `unknown --format "ssh"; valid values are "openpgp" and "minisign"`. |
| `--output` | `<input>.sig` / `<input>.minisig` | Path to write the detached signature. The default follows `--format`. |
| `--created` | *(now)* | Signature creation time, RFC3339, truncated to whole seconds. Pin it for byte-identical re-runs. |

`--backend` and `--key-id` are marked required by cobra, so omitting either
fails with `required flag(s) "backend", "key-id" not set` before anything is
read from disk.

## Flags for `--format openpgp` only

| Flag | Default | Description |
|------|---------|-------------|
| `--public-key` | *(required for this format)* | Path to the armored OpenPGP public key (`.asc`) that identifies the signature. The backend's public half must match it, or `sign` refuses to proceed. |
| `--append` | `false` | Merge the new signature into an existing armored signature at `--output` instead of overwriting it, producing one armored block with multiple signature packets. When `--output` does not exist yet, the signature is written on its own. |

`--public-key` is checked in the command body rather than marked required by
cobra, because the minisign path has to reject it. Omitting it fails with
`--public-key is required for --format openpgp`, and that check runs before the
backend is resolved, so a typo in `--backend` will not be the error you see
first.

## Flags for `--format minisign` only

| Flag | Default | Description |
|------|---------|-------------|
| `--project` | *(none)* | Project this artefact belongs to. Recorded in the signature's **signed** trusted comment, so tampering with it breaks verification. Omitted, minisign's own default comment is emitted. |

## Backend-contributed flags

A backend that needs its own flags registers them onto the same flag set, so
they appear in `--help` alongside the generic ones. With the AWS KMS backend
compiled in, as it is in sigillum, that adds:

| Flag | Default | Description |
|------|---------|-------------|
| `--kms-region` | `eu-west-2` | AWS region the KMS key lives in. |

The default matches the `terraform-aws-signing-kms` module's default region.
Consumers elsewhere override it.

## Which flag combinations are refused

Wrong combinations are hard errors, not ignored flags. Accepting one silently
would leave you believing something was in play that was not.

| What you passed | What happens |
|---|---|
| `--format minisign --public-key …` | `--public-key is not accepted for --format minisign; it is a --format openpgp flag` |
| `--format minisign --append` | `--append is not accepted for --format minisign; it is a --format openpgp flag` |
| `--format openpgp --project …` | `--project is not accepted for --format openpgp; it is a --format minisign flag` |
| `--format openpgp` with an Ed25519 key | `computing signature: DetachSign: ed25519.PublicKey: unsupported key type: a signer must hold an RSA key` |
| `--format openpgp --backend local` with an armored OpenPGP secret key (the Ed25519 `.priv.asc`) | `constructing signer: ./ed.priv.asc: unsupported key type: an armored OpenPGP secret key; the local backend reads PEM only`, with the hints `OpenPGP signing takes an RSA key (keys generate --algorithm rsa); an Ed25519 key signs with --format minisign` and `write the private half as PKCS#8 PEM instead (keys generate --private-format pem)` |
| `--format minisign --backend local` with the same file | The same error, with only the `--private-format pem` hint |
| `--format minisign` with an RSA key | `minisign requires an Ed25519 signing key, but --key-id resolved to *rsa.PublicKey; RSA keys sign the OpenPGP manifest path (--format openpgp) instead` |
| `--output` naming the input file | `refusing to write signature to "art.txt" which equals the input path "art.txt"` |
| `--output` naming the `--key-id` file or the `--public-key` file, or a link to either | `--output names a file this command is reading: it resolves to key.pem, which is also --key-id` |

The first three refusals follow from the formats. A minisign signature carries
its own key identifier, so its identity comes from `--backend` and `--key-id`,
and there is no public key to pass. `--append` merges a new signature into an
existing armored OpenPGP signature, and minisign has no such block.
`--project` is recorded in minisign's trusted comment, and an OpenPGP signature
has no trusted comment to hold it.

The clobber guard is not fooled by a different spelling of the same path. It
compares cleaned paths first, then falls back to `os.SameFile` when both exist,
so a symlink, a hard link, or an absolute-versus-relative form is caught too.

## How the signature timestamp is chosen

`--created` takes an RFC3339 instant and truncates it to whole seconds. An
OpenPGP v4 signature packet stores creation time as a `uint32` of seconds, so a
sub-second value could not survive. An unparseable value fails with
`parsing --created "nope" as RFC3339`.

The two formats resolve an *unset* `--created` differently:

| Format | `--created` set | `--created` unset |
|---|---|---|
| `openpgp` | that instant | now, truncated to whole seconds |
| `minisign` | that instant | `SOURCE_DATE_EPOCH` if set (Unix seconds), else now |

`SOURCE_DATE_EPOCH` is the reproducible-builds convention, and it is honoured on
the minisign path only. A pipeline that already exports it gets byte-identical
artefact signatures without threading another flag through. A non-numeric value
fails with `parsing SOURCE_DATE_EPOCH "nope" as Unix seconds`.

Same content, same key and same timestamp produces a byte-identical signature in
both formats.

## What `--append` is for

During a key-rotation overlap window, one file can carry signatures from two
keys:

```bash
sigillum sign --backend aws-kms --key-id alias/release-signing-v1 \
    --public-key v1.asc --output checksums.txt.sig checksums.txt

sigillum sign --backend aws-kms --key-id alias/release-signing-v2 \
    --public-key v2.asc --output checksums.txt.sig --append checksums.txt
```

The result is one armored block holding both signature packets, in the order
they were written. `gpg --verify` exits with status 2 unless the reader has both
public keys. See
[Dual-sign during key rotation](../../how-to/sign-a-release-artefact.md#dual-sign-during-key-rotation-append).

`--append` reads the existing file, merges packets and rewrites it. When
`--output` does not exist the fresh signature is written unchanged, so passing
`--append` on the first pass is safe. When the existing file is armored but is
not a signature block it fails with
`armored input 0 is "PGP PUBLIC KEY BLOCK", not "PGP SIGNATURE"`.

There is no minisign equivalent. Rotate minisign keys with `keys publish
--generation` instead. See the [`keys` reference](keys.md).

## What gets written, and with what permissions

Signature files are written mode `0644`. A signature is public by design (it is
distributed alongside the thing it signs), so world-readable is correct rather
than an oversight.

The signature is written to a temporary file in the same directory and renamed
into place, so a run that fails leaves the previous signature alone. An
`--output` that is a symbolic link, a directory or a device is refused with
`destination is not a regular file`.

## What the log line tells you

A successful OpenPGP run emits one INFO line on stderr:

```
INFO Signed file backend=local key_id=./release.pem public_key=./release.asc input=checksums.txt output=checksums.txt.sig sig_creation_time=2026-08-02T20:56:22Z fingerprint=9458EAFEE4BB318B70A551461DE7F151A3EA2FBF
```

The fingerprint is parsed back out of the `--public-key` file, so it is a cheap
check that you signed with the identity you meant to. It is omitted if that file
does not parse as exactly one OpenPGP entity; the signature is still written.

The minisign run reports different fields, including the minisign key identifier
and the trusted comment's timestamp:

```
INFO Signed artefact format=minisign backend=local key_id=./artefact.pem minisign_key_id=846E063241A4289F input=tool.tar.gz output=tool.tar.gz.minisig project=mytool trusted_comment_time=2026-08-02T20:56:30Z
```

The trusted comment written into the `.minisig` looks like this, tab-separated,
and is covered by the signature:

```
trusted comment: timestamp:1785704190	file:tool.tar.gz	hashed	project:mytool	key:846E063241A4289F
```

## `sign image` {#sign-image}

`sigillum sign image <registry>/<repository>@sha256:<hex>` signs a container
image and pushes the signature to the image's own registry, in both forms
cosign verifies:

| Form | Where it is pushed |
|---|---|
| Legacy cosign signature | `<repository>:sha256-<hex>.sig` |
| Sigstore bundle | an OCI referrer of the image, or the `<repository>:sha256-<hex>` fallback index where the registry has no referrers API |

Nothing is uploaded to a transparency log.

```bash
sigillum sign image <registry>/<repository>@sha256:<hex> [flags]
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--backend` | *(required)* | Signing backend, as for `sign`. |
| `--key-id` | *(required)* | Backend-specific key identifier, as for `sign`. |
| `--registry-username` | *(none)* | Registry username. Needs `--registry-password-stdin`. |
| `--registry-password-stdin` | `false` | Read the registry password from the first line of stdin. Needs `--registry-username`. |

Backend-contributed flags (`--kms-region` for `aws-kms`) apply here too.

There is no password flag. A password on the command line ends up in shell
history and in the process list, so it is read from stdin only. Without
`--registry-username`, credentials come from the Docker config, which is what
`docker login` and `crane auth login` write.

### Which key to use

The key decides the signature algorithm. **ECDSA P-256** is the one every image
verifier surveyed accepts, and `keys generate-image` writes one. Ed25519 and
RSA keys sign too, but check that your verifier accepts them first.

### Which inputs are refused

| Input | Error |
|---|---|
| A tag instead of a digest | `signing image: "localhost:1/x:latest" names a tag; sign repository@sha256:<hex>: image reference must name a sha256 digest` |
| `--registry-username` without `--registry-password-stdin`, or the reverse | `--registry-username and --registry-password-stdin go together` |
| An empty first line on stdin | `--registry-password-stdin read an empty password: --registry-username and --registry-password-stdin go together` |

A tag is refused because signing what a tag points at now races whoever moves
the tag next. Resolve the tag to a digest first (`crane digest`, or the digest
your build step printed) and sign that.

### What it writes

On success it prints where each form went on stdout, so a pipeline can capture
them:

```
signature: <repository>:sha256-<hex>.sig
bundle: <repository>@sha256:<bundle-hex>
```

It also logs one INFO line on stderr, `Signed image`, with the `image` and
`backend` it used.

### Verifying the result

```bash
cosign verify --key image.pub --insecure-ignore-tlog <repository>@sha256:<hex>
```

`--insecure-ignore-tlog` is needed because nothing went to a transparency log.
For a KMS key, give cosign the public half exported from the key service.

## Related

- [Sign a release artefact](../../how-to/sign-a-release-artefact.md): the
  OpenPGP procedure, including AWS KMS and CI
- [Sign an artefact for Rust consumers](../../how-to/sign-an-artefact-for-rust-consumers.md):
  the minisign procedure
- [Sign a container image](../../how-to/sign-a-container-image.md): the image
  procedure, including GitLab CI
- [`keys` command reference](keys.md)
- [What sigillum does not do](../../explanation/what-sigillum-does-not-do.md)
