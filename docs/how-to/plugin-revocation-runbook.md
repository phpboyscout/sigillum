---
title: Plugin revocation runbook template
description: A template for the runbook a tool with plugins keeps beside its code, holding the upload command, the address and the platforms that sigillum's revocation how-to cannot know.
date: 2026-12-24
tags: [how-to, revocation, plugins, template]
authors: [Matt Cockayne <matt@phpboyscout.uk>]
---

# Plugin revocation runbook template

Copy this into your tool's documentation and fill it in before the first plugin
ships. Try every command with the
[empty first list](revoke-a-plugin.md#before-you-ship-your-first-plugin).

````markdown
# Revoking a <tool> plugin: runbook

The steps are in sigillum's "Revoke a plugin" how-to. This page has only what is
different for <tool>. Don't write here who holds the authority key or where it is
kept. That belongs in a private runbook.

| | |
|---|---|
| Name to pass to `--tool` | `<tool>` |
| Authority public key | `<RW… line>`, also in `<trust-keys dir>/plugin-revocation/authority.pub` |
| Last list | `<trust-keys dir>/plugin-revocation/revocations.json`, on `<default branch>` |
| Address the tool reads | `<https://…/revocations.json>` |
| Platforms each plugin ships for | `<linux/amd64, linux/arm64, darwin/arm64, …>` |
| Where plugin releases and their checksums are | `<URL>` |
| Who can upload | `<role or team>` |
| Who can merge and release <tool> | `<role or team>` |

## Take a bad build down

```bash
<exact command, or the page and button>
```

## Upload the list

The signature first, then the list.

```bash
<exact command for revocations.json.minisig>
<exact command for revocations.json>
```

If the site has a cache, clear both addresses:

```bash
<exact command>
```

## Download it again

```bash
mkdir -p published
curl -fsSo published/revocations.json <https://…/revocations.json>
curl -fsSo published/revocations.json.minisig <https://…/revocations.json.minisig>
```

## Check with this plugin

A plugin known to be good, for `<tool> plugin trust`: `<name>`

## Replace the authority key

The steps are in the how-to, under "If the authority key has changed". For
<tool>:

- Old public key, for `--previous-authority`: `<RW… line>`
- Release that carries the new key: `<version>`
- Upload the new key's list only after that release is out.

## Tried out

| Date | Epoch | What | Problems found |
|---|---|---|---|
| | 1 | Empty first list | |
````
