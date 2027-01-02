# sigillum

**A standalone CLI that signs release artefacts and container images, and decrypts the vulnerability reports sent to your security contact.**

`sigillum` does two jobs for a project's release pipeline and security contact.

It produces **signatures** over release artefacts: OpenPGP for checksum
manifests, minisign for the artefacts themselves. `sign image` signs a
container image by digest and pushes the signature to its registry in the
forms cosign verifies. The `sign` and `keys` commands began in gtb and now live
here as **top-level** commands, so a release pipeline written in any language
can call them.

It also **receives encrypted vulnerability reports**. `certificate` assembles
the OpenPGP certificate you publish at your security contact address, and
`decrypt` reads the reports researchers send to it. Both keys behind that
certificate live in a key service. The private halves never leave it, so
decrypting a report is a key-service call rather than a key on a laptop.

There is no verify command. See [What it does not do](#what-it-does-not-do).

It is built on [gtb](https://gitlab.com/phpboyscout/go-tool-base), but your own
pipeline needs neither gtb nor Go. Install one binary and sign.

## What it does

- **`sigillum sign <input-file>`** produces a **detached** signature over a file
  using a configured backend. The format is armored OpenPGP
  (`--format openpgp`, the default) for checksum manifests, or minisign
  (`--format minisign`) for release artefacts. The private key never leaves the
  KMS or the local PEM file.
- **`sigillum sign image <repository>@sha256:<hex>`** signs a container image
  by digest and pushes the signature to its registry, both as a cosign
  signature and as a Sigstore bundle. A tag is refused. Verify it with
  `cosign verify --key`.
- **`sigillum keys generate`** generates a fresh keypair locally (Ed25519 or
  RSA) and writes both halves.
- **`sigillum keys mint`** mints an ASCII-armored OpenPGP public key from an
  existing signer, such as an AWS KMS key.
- **`sigillum keys wkd`** builds a Web Key Directory tree from your public keys,
  so verifiers can fetch them from your own domain.
- **`sigillum keys generate-image`** generates an ECDSA P-256 keypair for
  image signing, for tests and local registries. Production image keys live in
  a key service.
- **`sigillum keys minisign`** prints the minisign public key that release
  consumers (cargo-binstall, rtb-update) pin.
- **`sigillum keys publish`** stages a minisign public key into a static keys
  site, with a machine-readable `keys.json` manifest.
- **`sigillum certificate`** assembles the OpenPGP certificate to publish at
  your security contact address, from a certification key and an encryption
  subkey that both live in a key service. The same `--created` and the same
  keys always give the same fingerprints, because the creation time is hashed
  into them. Byte-identical output also needs `--signed-at` and
  `--reproducible`.
- **`sigillum decrypt [message]`** reads a vulnerability report encrypted to
  that certificate, from a file or from stdin. A message addressed to a
  different certificate is refused before any key-service call is made.

## What it does not do

**There is no `sigillum verify`.** sigillum signs and decrypts. Verification
happens elsewhere: `gpg --verify` for OpenPGP output, `minisign -Vm` (or the
consumers themselves) for `.minisig` output, and the Go library
`gitlab.com/phpboyscout/go/signing-openpgp/verify` for tools checking their own
downloads during self-update.

The OpenPGP and minisign paths also need **different key algorithms** (RSA and
Ed25519 respectively), and one key cannot serve both. The full list of limits is
in [`docs/explanation/what-sigillum-does-not-do.md`](docs/explanation/what-sigillum-does-not-do.md).

## Architecture

The signing logic is upstream in the `go/signing` family of modules, and sigillum
adds none of its own: its `sign`, `keys`, `revoke` and `root` commands are the command
line over those modules. The encryption side is different. The cryptographic
primitives and the
certificate assembler are upstream in `go/encryption`, but reading an OpenPGP
message for `decrypt` (the framing, the
walk over recipients, the size and compression bounds) lives in sigillum's
`internal/openpgp`, because nothing upstream does it.

```
sigillum
   ├─ sign, keys      →  go/signing-openpgp   OpenPGP keys, signatures and WKD
   │                     go/signing-minisign  minisign keys and signatures
   ├─ keys rotate,    →  go/signing-trust     rotation manifests and
   │  revoke                                  revocation lists
   ├─ root            →  go/signing-tuf       a TUF repository's root and
   │                                          top-level targets
   ├─ sign image      →  go/signing-sigstore  cosign signature + Sigstore bundle
   │   (all sigillum's own pkg/cmd)
   │       └─ all through  go/signing      backend registry, key files, keys site
   │           ├─ go/signing-aws-kms   AWS KMS backend   (blank-imported)
   │           └─ go/signing/local     local PEM backend (blank-imported)
   │
   ├─ decrypt         →  internal/openpgp  →  go/encryption
   │                      (message reading)     (certificate assembly and parsing,
   └─ certificate     →  go/encryption           ECDH key derivation, key unwrap)
       (both sigillum's own pkg/cmd)
           ├─ go/encryption-aws-kms   AWS KMS backend   (blank-imported)
           └─ go/encryption/local     local PEM backend (blank-imported)
```

The two sides are separate all the way down, including their key-service
registries. Signing needs a key that signs, decryption needs one that performs
ECDH key agreement, and `--backend` selects from whichever registry the command
uses.

- **`go/signing`** holds the backend registry, the key-file writer and the
  keys-site writer. `go/signing-openpgp`, `go/signing-minisign`,
  `go/signing-sigstore` and `go/signing-trust` each hold the logic for their own
  format.
- **`sign`, `keys` and `revoke`** live in sigillum's own `pkg/cmd`. They parse
  flags, resolve the backend and call the module for the format. Each backend
  describes its own settings, and the commands turn those into flags, so a
  backend that is not compiled in contributes none.
- **`go/encryption`** holds the OpenPGP certificate assembler and parser, the
  RFC 6637 key derivation and the AES key unwrap. The `decrypt` and
  `certificate` commands live in sigillum's own `pkg/cmd` rather than upstream,
  because sigillum is their only consumer.
- **sigillum** attaches those commands to its root and blank-imports the backends
  it ships. Which backends are compiled in is a build-time decision. A regulated
  build can drop a blank import and rebuild, and linker dead-code elimination
  keeps the unused SDK out of the binary.

See [`docs/explanation/`](docs/explanation/index.md) for the full rationale.

## Install

Install the latest release with `go install`:

```bash
go install gitlab.com/phpboyscout/sigillum/cmd/sigillum@latest
```

The `main` package lives at `cmd/sigillum/`, so the install path ends in
`/cmd/sigillum`. Alternatively, download a pre-built binary from the
[GitLab Releases](https://gitlab.com/phpboyscout/sigillum/-/releases) page.

Each release's `checksums.txt` is signed. Fetch the release key over WKD from
`release-v2@phpboyscout.uk` and verify:

```bash
gpg --auto-key-locate clear,wkd --locate-keys release-v2@phpboyscout.uk
gpg --verify checksums.txt.sig checksums.txt
sha256sum --ignore-missing -c checksums.txt   # macOS: shasum -a 256 --ignore-missing -c
```

`gpg --verify` must report a good signature and this primary key fingerprint:

```text
Primary key fingerprint: E969 F9AB 1678 97D8 76B6  A93A A44A 36F8 D7AC F36D
```

The fingerprint is the check that matters. The WKD address serves two older
keys under the same user ID, and a signature from either would also read
"Good signature". A fresh keyring also warns that the key "is not certified
with a trusted signature". That is expected, and the fingerprint is what
answers it. Use `release-v2@`, not `release@`. `release@` serves the keys from before the
rotation, and gpg reports "No public key" against a current release.

## Quick start

Generate a local keypair, sign a file and verify it. No cloud account is needed:

```bash
# 1. Generate a keypair (algorithm is an explicit, required choice)
sigillum keys generate --algorithm rsa --rsa-bits 4096 \
    --name "Test Signer" --email test@example.org \
    --output release.asc --private-output release.pem

# 2. Sign a file with the local backend
sigillum sign --backend local --key-id ./release.pem \
    --public-key ./release.asc checksums.txt   # writes checksums.txt.sig

# 3. Verify with gpg
gpg --import release.asc
gpg --verify checksums.txt.sig checksums.txt
```

For the production AWS KMS path (`--backend aws-kms --kms-region … --key-id
alias/…`) and CI with OIDC, see
[Sign a release artefact](docs/how-to/sign-a-release-artefact.md).

## Documentation

The documentation site source lives in [`docs/`](docs/) and follows the
[Diátaxis](https://diataxis.fr/) framework:

- **[Tutorials](docs/tutorials/index.md)**: install, generate a key, sign and
  verify.
- **[How-to guides](docs/how-to/index.md)**: sign a release artefact, sign an
  artefact for Rust consumers, generate or mint a key, publish a WKD tree,
  receive an encrypted report.
- **[CLI reference](docs/reference/cli/index.md)**: every command, flag,
  default and failure mode.
- **[Configuration reference](docs/reference/config/index.md)**: the keys the
  framework reads, and the ones that do not exist.
- **[Explanation](docs/explanation/index.md)**: the architecture, its
  rationale, and
  [what sigillum does not do](docs/explanation/what-sigillum-does-not-do.md).

Serve the site locally with `just docs-serve`.

## Prerequisites

- **Go**, at the version on the `go` line of [`go.mod`](go.mod) or newer, to
  build and install from source. Go 1.21 and later download it themselves.

The following are only needed for **development** (each is invoked by a `just`
recipe): [`just`](https://github.com/casey/just),
[`golangci-lint`](https://golangci-lint.run),
[`pre-commit`](https://pre-commit.com), `zensical` (docs site), and
[`goreleaser`](https://goreleaser.com).

## Build and develop

This repository ships a [`justfile`](justfile) with the common tasks:

```bash
just            # tidy + generate + build → bin/sigillum
just build      # the same, explicitly
just install    # install the built binary into $GOPATH/bin

just test              # unit tests with coverage
just test-race         # tests under the race detector
just test-e2e          # behaviour suite (sets INT_TEST_E2E=1)
just test-integration  # integration tests (sets INT_TEST=1)
just lint              # golangci-lint
just check             # pre-commit hooks across the tree
just ci                # tidy, generate, test, test-race, lint
```

Run `just ci` before opening a merge request; it mirrors what CI runs. The e2e
and integration suites are gated by environment variables, and a bare
`go test` of them runs nothing and still reports `ok`, so use the `just`
recipes.

### Project layout

| Path | What lives there |
| --- | --- |
| `cmd/sigillum/` | The `main` entry point and the blank imports that decide what is compiled in: signing backends (`signing.go`), encryption backends (`encryption.go`), the OS keychain (`keychain.go`) and the GitLab release source (`forge.go`). |
| `pkg/cmd/root/` | The root command: wiring, config loading, and attaching `sign`, `keys`, `revoke`, `root`, `decrypt` and `certificate`. |
| `pkg/cmd/sign/`, `pkg/cmd/keys/` | The signing commands. `keys` is a group with one package per subcommand. |
| `pkg/cmd/revoke/` | The command that issues a tool's plugin revocation list. |
| `pkg/cmd/ceremony/` | The `root` command group, which signs with a TUF repository's offline keys. `pkg/cmd/root` was taken. |
| `internal/ceremony/` | What `root` does: the plan, the steps, the folder and the signatures. |
| `pkg/cmd/decrypt/`, `pkg/cmd/certificate/` | The encrypted-report commands. |
| `internal/openpgp/` | Reading and decrypting an OpenPGP message for `decrypt`. |
| `internal/signcmd/` | What `sign` and `keys` share: the backend flags, `--backend` selector resolution and key-file writing. |
| `internal/opfile/`, `internal/opdest/`, `internal/oprun/` | File handling and argument checks shared by `decrypt` and `certificate`. |
| `internal/version/` | Build-time version metadata (injected via ldflags). |
| `features/` | The Godog behaviour suite. |
| `docs/` | The documentation site source (built by `zensical`). |
| `.gtb/` | The gtb generator manifest and ignore rules. |

`pkg/cmd/root/cmd.go` is generated by gtb from `.gtb/manifest.yaml`. Change it
by re-running the generator, not by hand. The `cmd.go` files under
`pkg/cmd/sign/` and `pkg/cmd/keys/` are the exception. They are written by hand,
because they build flags from each linked backend's settings, and `.gtb/ignore`
keeps the generator off them.

## Contributing

- Follow [Conventional Commits](https://www.conventionalcommits.org/) for every
  commit. The changelog and version bumps are computed from them.
- Run `just ci` before opening a merge request.

## Releasing

Releases are cut by colophon, the estate's release tool, which proposes a
release merge request from the Conventional Commits on `main`. Merging that
request tags the release, and the tag pipeline runs
[GoReleaser](https://goreleaser.com) to publish the build artefacts and deploys
the docs site.

## License and source

- Repository (source and issues): <https://gitlab.com/phpboyscout/sigillum>
- Framework docs (gtb): <https://gtb.phpboyscout.uk/>
