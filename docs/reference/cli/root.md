---
title: root
description: Reference for sigillum root, the offline commands that make a TUF repository's root and top-level keys and sign the files that say who may sign releases. The subcommands, their flags, the plan's fields, the folder and what is refused.
tags: [reference, cli, root, tuf, keys, ceremony]
---

# `root`

Make the offline keys of a TUF repository, and sign the two files that say who may
sign everything else. No command in this group opens a connection, and none is
offered to agents over MCP.

```text
sigillum root key <file>
sigillum root prepare --plan <plan.yaml> (--current <folder> | --first) --out <folder> [--renew-root]
sigillum root sign <folder> --key <file>
sigillum root check <folder>
```

For the whole job, see [Hold a root ceremony](../../how-to/hold-a-root-ceremony.md).
The design is
[sigillum spec 0010](https://gitlab.com/phpboyscout/sigillum/-/wikis/specs/0010-release-and-root-commands).

## `root key`

Make an ECDSA P-256 key. The private half is written to the file you name, as
encrypted PKCS#8. The public half goes beside it with the extension `.pub`. The
key's ID is printed.

The passphrase is typed twice at a terminal. No flag or variable takes it, and an
empty one is refused. Neither file is ever overwritten.

## `root prepare`

Work out the files that lead from what is published to what a plan asks for, and
write them unsigned. What each step changes is printed first.

| Flag | Default | Description |
|------|---------|-------------|
| `--plan` | *(required)* | YAML file that says who should be able to sign. |
| `--current` | *(none)* | Folder with a copy of the published root and top-level targets, by their numbered names. The newest of each is used. |
| `--first` | `false` | Write a repository's first files. Only when nothing is published. |
| `--out` | *(required)* | Folder to write. It must be new or empty. |
| `--renew-root` | `false` | Write a new root even though the plan doesn't change it. |

Exactly one of `--current` and `--first` is needed.

A new root is written when the plan changes the root or top-level keys, how many of
them must sign, or the online key. A plan that
changes nothing renews both files. Each lasts 365 days.

### The plan

Paths are relative to the plan. Every key is a PEM file with one ECDSA P-256 public
key. A field that isn't listed here is refused.

| Field | Default | Description |
|-------|---------|-------------|
| `version` | *(required)* | `1`. |
| `root.keys` | *(required)* | The root keys. |
| `root.needed` | `2` | How many of them must sign. |
| `targets.keys` | *(required)* | The top-level keys. |
| `targets.needed` | `2` | How many of them must sign. |
| `online` | *(required)* | The key that signs the snapshot and the timestamp. |
| `products` | *(required)* | At least one product. |
| `products[].name` | *(required)* | Lower-case letters and digits, with single dots or hyphens between them. |
| `products[].notary` | `required` | `required`, `joining` or `none`. |
| `products[].older` | *(none)* | `keep`, to keep releases from before the notary. |
| `products[].approvals` | `1` | How many approvers must sign a release. `0` is allowed. |
| `products[].ci_key` | *(required)* | The pipeline's key. |
| `products[].notary_key` | *(none)* | The notary's key. Needed unless `notary` is `none`, and refused if it is. |
| `products[].approvers[].key` | *(required)* | An approver's key. |
| `products[].approvers[].replaces` | *(none)* | Keys that this one takes over from, each a file or a key ID. |

### How many steps

| Change | Steps |
|---|---|
| The first files, a renewal, or an approver added | one |
| A pipeline's, notary's or approver's key replaced | two |
| An approver removed | two |
| More approvals needed | two |
| From `notary: none` to `required` | two. The first says `joining` |
| From a notary to `none` | one |
| A product retired | one |
| New products | one for each, because clients stop at the first listed product with no release |

## `root sign`

Show what every step changes, ask for the key's passphrase, and sign each file that
lists the key. A key signs every step it can in one run. A signature that no longer
verifies is replaced.

| Flag | Default | Description |
|------|---------|-------------|
| `--key` | *(required)* | Private key file to sign with. |

It fails, and changes nothing, if the folder breaks a rule or no file lists the key.
It also fails when a root is still waiting for its top-level targets, but keeps
whatever it did sign. Signing twice with the same key succeeds and changes nothing.

## `root check`

Check every file, and print what changes, which keys have signed and which haven't.
It changes nothing, and it fails until every file has the signatures it needs.

Each new root's fingerprint is printed. It's the SHA-256 of the canonical JSON of the
root's signed part, so adding a signature doesn't change it.

## The folder

```text
signing/
  published/   a copy of what --current held: 1.root.json, 1.targets.json
  step-1/      2.root.json if there's a new root, and 2.targets.json
  step-2/      3.targets.json
```

Nothing else may be in a step's folder. A file whose name has the wrong version is
refused.

## What is refused

| Refused | Why |
|---|---|
| A key that isn't ECDSA P-256 | No other kind is supported by every signer and client. |
| The online key as a product's key | The job that publishes could sign releases. |
| The online key, or a product's CI or notary key, as a root or top-level key. This includes one that the same plan replaces | A job that signs by itself could help to change who signs releases. |
| A required signer other than `ci` and `notary` | sigillum has no command to sign as one. |
| A delegated review | A tool must not trust a review that someone else may have skipped. |
| Some products with a notary and others without | One online key signs for them all. |
| More approvals than approvers | Nothing could ever be released. |
| Two approvers that replace the same one | One person could approve twice. |
| A published root or top-level targets that don't verify | The change would start from a forgery. |

Make a new key for each offline role, and don't reuse one.
