---
title: Revoke a plugin
description: Issue a signed revocation list with sigillum revoke, so that installed copies of a tool stop trusting a plugin signing key, one plugin build or one version of the tool, then publish it and check it arrived.
date: 2026-12-24
tags: [how-to, revocation, plugins, minisign, signing]
authors: [Matt Cockayne <matt@phpboyscout.uk>]
---

# Revoke a plugin

To stop installed tools running a bad plugin, sign a new revocation list with
`sigillum revoke`, then publish it. **A revoke is permanent.** To bring a plugin
back you release a new build.

```bash
sigillum revoke --tool mytool --previous ./revocations.json \
    --build-file ./linux_amd64/mytool-deploy --build-file ./darwin_arm64/mytool-deploy \
    --backend local --key-id <(age -d /media/authority/mytool-authority.pem.age) --output-dir ./out
```

You need the tool's **authority key** (an Ed25519 key whose public half is built
into the tool), [`age`](https://age-encryption.org),
[`minisign`](https://jedisct1.github.io/minisign/) and bash or zsh. Work on a
machine that runs no AI agent sessions, because one could read the key while it
is in use.

Every flag is in the [`revoke` reference](../reference/cli/revoke.md). The `gtb`
commands below need go-tool-base v0.59.0 or later.

Your tool's own runbook has the upload command and the address. If it has none,
[write one](#before-you-ship-your-first-plugin) before you need it.

## Decide what to revoke

If the bad build can still be downloaded, take it down first.

| What went wrong | Do this |
|---|---|
| One plugin release is bad, and you know how it was built and signed | Revoke that build, for every platform it was published for |
| You don't know how a bad build came to be signed | Revoke the build now. Then treat the signing key as stolen |
| A plugin signing key is stolen | Revoke any bad builds you know of now. If more are being handed out, revoke the key now too. Otherwise, first release the tool with a new plugin key, and the plugins signed with it. Either way, every plugin the old key signed stops |
| A version of the tool must not run plugins | Revoke that version. Its users lose every plugin that has the check until they update |

## Collect the files

**The last list and its signature.** Take `revocations.json` and
`revocations.json.minisig` from `plugin-revocation/` in the tool's trust-keys
directory, on the default branch of its repository. If an open merge request has
a newer list, use that one. An old list leaves out the latest revokes, and the
command can't tell.

**For a build,** the published executable for every platform, from the bad
release. Check each download against that release's checksums file before you
unpack it. Don't rebuild them, because a rebuild has a different digest. Don't
run them.

**For a key,** the old public key file. The repository may already hold the new
one, so take it from the last release tag before the change. Then prove that it
signed the bad plugin:

```bash
gpg --dearmor < old-plugin-key.asc > old-plugin-key.gpg
gpgv --keyring ./old-plugin-key.gpg mytool-deploy.sig mytool-deploy
```

Revoke the key only if that prints `Good signature`. `No public key` means the
file holds a different key. `BAD signature` means the plugin doesn't match its
signature, so it says nothing about the key.

We tested this with a program signed by `sigillum sign`. It hasn't been run on a
published plugin yet.

## Sign the list

Run `sigillum revoke` with what you are revoking:

| To revoke | Pass |
|---|---|
| A build | `--build-file` for each platform's executable |
| A build you no longer have | `--build sha256:<digest>` |
| A signing key | `--key-file old-plugin-key.asc` |
| A version of the tool | `--host-version 1.4.0` |

`age` asks for the key file's passphrase. The command then shows the previous
list's date, the authority key, each new entry and what it carries over. Before
you type the tool's name, check that:

- every platform is there, and the files are from the bad version
- the previous list's date is the one you expect
- the authority is the key in `plugin-revocation/authority.pub`

Any other answer stops it, and nothing is signed.

## Publish it

1. **Open the merge request first,** so that the next person starts from the
   right list. In the tool's repository, on a new branch:

   ```bash
   gtb enable plugins --revocation-list ./out/revocations.json
   ```

2. **Upload both files to the tool's website,** the signature first and then the
   list. The command is in the tool's runbook.
3. **Merge the request the same day, and release the tool.** That reaches
   installs that don't read the website.
4. **Build the list into the next release of each plugin,** which is how a
   revoked version of the tool reaches people who don't update.

## Check it arrived

**Never run the bad plugin, or `plugin trust` on it, to see whether it is
refused.** `plugin trust` starts a plugin when nothing stops it.

Download both files again, and compare them with the ones you signed:

```bash
cmp ./published/revocations.json ./out/revocations.json
cmp ./published/revocations.json.minisig ./out/revocations.json.minisig
```

Then use a machine whose copy of the tool hasn't read the list. Trust a plugin
you know is **good**, which fetches the list, and ask `doctor` what arrived:

```bash
mytool plugin trust mytool-good
mytool doctor
```

`doctor` gives the list's epoch and the number of keys, builds and versions
revoked. It names each installed plugin that would be refused, and starts none.

Other copies read the website when a person runs the tool at a terminal and its
update check is due, once a day by default. Installs that are pinned, unattended
(CI, or no terminal) or managed by a package manager skip that check, and wait
for your releases. So do development builds and tools built without the update
command. On any of those, `plugin trust` still fetches the list. A tool built
without the address, without an authority key or without plugin verification
never reads the website.

## Before you ship your first plugin

1. **Create the authority key** straight into an encrypted file, so the plain key
   is never on disk:

   ```bash
   openssl genpkey -algorithm ed25519 | age -p -o mytool-authority.pem.age
   ```

2. **Write out its public half.** This is the file you build into the tool:

   ```bash
   sigillum keys minisign --backend local \
       --key-id <(age -d mytool-authority.pem.age) --output mytool-authority.pub
   ```

3. **Turn release signing on in the tool,** if it isn't already. The release
   public key must be in `internal/trustkeys/keys/`. Without it the tool can't
   update itself, so your next release can't reach the people who have it.
4. **Write the tool's runbook** from [the template](plugin-revocation-runbook.md), with the real upload command
   and address.
5. **Issue an empty list** with `--first`, and take it through every step above.
   The first time, `gtb` needs the key and the address as well as the list:

   ```bash
   gtb enable plugins --revocation-authority ./mytool-authority.pub \
       --revocation-list ./out/revocations.json \
       --revocation-url <the address the tool reads>
   ```

   An empty list revokes nothing. It proves the key, the upload and the tool
   work together, and it gives the next list something to build on. `plugin
   trust` reports nothing for an empty list, so look for epoch 1 in `doctor`.

Use `--first` only for a tool that has never published a list.

## If the authority key has changed

The new key's first list follows the old key's last one. Pass that list as
`--previous`, and name the old public key:

```bash
sigillum revoke --tool mytool --previous ./revocations.json \
    --previous-authority <old RW… key> \
    --backend local --key-id <(age -d /media/authority/mytool-authority-2.pem.age) --output-dir ./out
```

Install the new key and its list in the tool's repository with one command:

```bash
gtb enable plugins --revocation-authority ./mytool-authority-2.pub \
    --revocation-list ./out/revocations.json
```

It refuses a new key without a list, and a list that leaves out an earlier
revoke. If it is interrupted, restore `internal/trustkeys/plugin-revocation/`
from version control and run it again. Never delete the list to get past an
error.

Release the tool, then upload the list. Copies of the tool that haven't updated
ignore the new key's lists.

## Read a list somebody gives you

`minisign` checks it against the tool's authority key, and the file is plain JSON:

```bash
minisign -Vm revocations.json -P <the tool's authority key>
```

Read the file only if that succeeds.
