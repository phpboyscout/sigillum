---
title: revoke
description: Reference for sigillum revoke, which signs a revocation list so that installed copies of a tool stop trusting a plugin signing key, a plugin build or a version of the tool. Flags, the question it asks, what it writes and what it refuses.
tags: [reference, cli, revoke, revocation, plugins, minisign]
---

# `revoke`

Write `revocations.json` and its minisign signature,
`revocations.json.minisig`, signed by a tool's plugin revocation authority.
Installed copies of the tool that read the list stop trusting the plugin signing
keys, plugin builds and tool versions it names. **A revoke can't be undone.**

```text
sigillum revoke --tool <name> (--previous <revocations.json> | --first)
                [--key-file <public key>]... [--build-file <path>]...
                [--build <sha256:…>]... [--host-version <version>]...
                [--since <RFC 3339>] [--previous-authority <RW…>] [--previous-tool <name>]
                --backend <selector> --key-id <ref>
                [--output-dir <dir>] [--force]
```

For the whole job, from deciding what to revoke to checking it arrived, see
[Revoke a plugin](../../how-to/revoke-a-plugin.md). The list's format is
[go/signing-trust spec 0001](https://gitlab.com/phpboyscout/go/signing-trust/-/wikis/specs/0001-revocation-lists),
and this command is
[sigillum spec 0009](https://gitlab.com/phpboyscout/sigillum/-/wikis/specs/0009-revoke).

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--tool` | *(required)* | Name of the tool whose plugins are revoked. You type it again to sign. |
| `--previous` | *(none)* | The tool's last `revocations.json`. Its `.minisig` must sit beside it. Everything in it is carried over, and the new list takes the next epoch. |
| `--first` | `false` | Issue the tool's first list, at epoch 1. Only for a tool that has never published one. It may revoke nothing. |
| `--key-file` | *(none)* | OpenPGP public key file of a plugin signing key, armored or binary, holding one key. Every plugin the key signed stops. Repeatable. |
| `--build-file` | *(none)* | A published plugin executable for Linux, macOS or Windows, not an archive. Give one for every platform. Repeatable. |
| `--build` | *(none)* | Digest of a plugin executable, `sha256:` and 64 lower-case hex digits, for when the file has gone. Repeatable. |
| `--host-version` | *(none)* | Version of the tool that must not run plugins. A leading `v` is dropped. Repeatable. |
| `--since` | now | RFC 3339 time to show users for everything new in the run. It has no other effect. |
| `--previous-authority` | *(the signer's key)* | Minisign public key (`RW…`) that signed `--previous`, when the tool's authority key has changed. |
| `--previous-tool` | *(the `--tool` name)* | Name that `--previous` gives the tool, when the tool has been renamed. The new list starts again at epoch 1. |
| `--backend` | *(required)* | Signing backend holding the authority key, such as `aws-kms` or `local`. |
| `--key-id` | *(required)* | The authority key: a KMS key ID, ARN or alias, or a PKCS#8 PEM path for `local`. Must be Ed25519. |
| `--output-dir` | `.` | Directory to write the two files into. Created if it is missing. |
| `--force` | `false` | Overwrite existing output files. |

Give exactly one of `--previous` and `--first`.

There is no flag for a typed key fingerprint. A subkey's fingerprint looks the
same as the primary key's, and revoking one would do nothing.

## The question

The command shows the previous list's date, the authority's public key, every
new entry and how much it carries over. It then waits for the tool's name:

```text
Revocation list for mytool, epoch 5
Previous list: epoch 4, issued 2026-11-02
Signing with authority RWRMTCwy9KhAalReu2jRMWyIaqAUrtkEgFZIA9FHNBZzyaQ089+PxvIG

New in this list: 2 builds
  linux/amd64   ./linux_amd64/mytool-plugin-aws
                sha256:1c8f0f6d2b1f4a7e9c3d5b8a6e4f2c1d0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e
  darwin/arm64  ./darwin_arm64/mytool-plugin-aws
                sha256:77d0c2e4a6b8d0f1e3c5a7b9d1f3e5c7a9b1d3f5e7c9a1b3d5f7e9c1a3b5d7f9

Carried over: 1 key, 3 builds, 0 host versions

A revoke can't be undone. To bring a plugin back you must release a new build.
Are these files from the bad version, and only that one?
Type mytool to sign, or anything else to stop:
```

Any other answer stops it, and so does an interrupt. Nothing is signed or
written, and the exit code isn't zero.

**No flag skips the question.** Without a terminal the command refuses to run,
so it can't be used in a pipeline. It is also [withheld from the MCP
server](mcp.md#withheld-commands).

## What it writes

`revocations.json` and `revocations.json.minisig`, both with mode `0644`. The
command verifies the signature with the authority's public key before it writes
either file. It writes both or neither. With `--force`, a failed second write
puts the earlier list back.

## What it refuses

| Refusal | Why |
|---|---|
| A run that adds nothing | There is nothing to sign. `--first`, a changed authority key and a renamed tool are exceptions. |
| A `--previous` the authority key didn't sign | It may be somebody else's list. |
| A private key as `--key-file` | Give the public key file. |
| A key file holding two keys, or one that can't be read | You could revoke the wrong one without knowing. |
| An archive, a script or a library as `--build-file` | Its digest matches no plugin executable. |
| The same build, key or version given twice | One of the files is probably the wrong one. |
| An authority key that isn't Ed25519 | A minisign signature needs Ed25519. |

A Linux program can be refused as a library when it was packed with a tool such
as UPX, or built with an old linker. If you are sure it is the
published executable, give its digest with `--build`.

An entry the previous list already holds is a warning, and it keeps its date.

**It can't tell that `--previous` is out of date.** The new list would then lack
the latest revokes. Check the date it shows.

## Read a list

sigillum has no command to read or check a list. `minisign` checks the
signature, and the file is plain JSON:

```bash
minisign -Vm revocations.json -P <the tool's authority key>
```
