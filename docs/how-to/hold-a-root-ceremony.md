---
title: Hold a root ceremony
description: How to make a TUF repository's offline keys, decide who may sign each product's releases, sign the root and top-level targets with no network, renew them each year, and replace a key that is lost or stolen.
tags: [how-to, tuf, root, keys, ceremony]
---

# Hold a root ceremony

Use this to set up a [TUF](https://signing.go.phpboyscout.uk/explanation/why-tuf/)
repository, to change who may sign its releases, or to renew its two offline
files. Everything here runs with no network.

Two files are signed by keys that stay offline:

- The **root** says which keys may sign the top-level targets, the snapshot and
  the timestamp. Every installed tool starts from a copy of it.
- The **top-level targets** list each product and who may sign its releases.

sigillum can't publish these two files yet. Until it can, publish them with
[go/signing-tuf](https://gitlab.com/phpboyscout/go/signing-tuf). After that,
[publish your releases](publish-releases-without-a-notary.md).

## Before you start

- **A machine with no network** that you trust, with sigillum on it. Set its clock
  by hand. The files last a year from when they're prepared, so a second machine
  whose clock runs behind refuses to sign them.
- **Storage for each key,** such as a USB stick each. Keep them in different
  places.
- **The public keys that stay in use:** the pipeline's, the notary's if you have
  one, each approver's, and the online key's. Each is an ECDSA P-256 public key in
  PEM. `sigillum keys generate-image` makes one in a file.

## 1. Make the offline keys

The defaults are three root keys, with any two needed, and two top-level keys,
with both needed. Run this once for each, with that key's own storage plugged in:

```bash
sigillum root key /media/stick-1/root-1.pem
```

You type a passphrase twice. **Nothing can recover the key without it.** The
command writes the encrypted key, and its public half beside it as `root-1.pub`.
It also prints the key's ID. Write that on the label, because `sign` and `check`
show IDs.

Copy every `.pub` file to one folder. The private files stay on their sticks.

## 2. Write the plan

A plan says who should be able to sign once the change is finished. Save it beside
the public keys:

```yaml
version: 1
root:
  keys: [root-1.pub, root-2.pub, root-3.pub]
targets:
  keys: [targets-1.pub, targets-2.pub]
online: online.pub
products:
  - name: mytool
    ci_key: mytool-ci.pub
    notary_key: notary.pub
    approvers:
      - key: alice.pub
```

With no notary, add `notary: none` to each product and leave out `notary_key`.
Either every product has no notary, or none of them does. Read
[what you give up](publish-releases-without-a-notary.md#what-you-give-up) first. The
[reference](../reference/cli/root.md#the-plan) has every field.

## 3. Prepare the files

For a new repository:

```bash
sigillum root prepare --plan plan.yaml --first --out ./signing
```

Once something is published, copy the published root and top-level targets to a
folder, with their numbered names such as `3.root.json`, and use that instead:

```bash
sigillum root prepare --plan plan.yaml --current ./published --out ./signing
```

It prints what each step changes: `+` for what is added, `-` for what is taken
away. Read all of it, and read every `Warning` and `Check the plan` line. Nothing
is signed yet, so you can delete the folder and start again.

## 4. Sign

The top-level keys go first, then the root keys:

```bash
sigillum root sign ./signing --key /media/stick-4/targets-1.pem
sigillum root sign ./signing --key /media/stick-5/targets-2.pem
sigillum root sign ./signing --key /media/stick-1/root-1.pem
sigillum root sign ./signing --key /media/stick-2/root-2.pem
```

Each holder sees the changes again before they type their passphrase. One run signs
every step that the key can sign. A root key that comes before the top-level keys
have finished is told to come back.

## 5. Check, and read out the fingerprint

```bash
sigillum root check ./signing
```

It fails until every file is finished, and lists the keys that are missing. For a
new root it prints a fingerprint. Read it aloud, and have everyone write it down.
It lets you recognise this root later, wherever you find a copy.

## 6. Publish one step at a time

Most changes to an existing signer make two folders, `step-1` and `step-2`:

1. **Publish step 1.** It adds the new key and keeps the old one, so releases that
   are already out stay valid.
2. **Move every product.** Each needs its current release signed by its new
   signers.
3. **Publish step 2.** It removes the old key.

`prepare` and `check` say what has to be true before each step. If you publish
step 2 too early, users of a product that hasn't moved can't update until it has.
**Don't forget step 2.** Until it's out, clients still accept the old key.

## Renew every year

Both files expire after a year. Run steps 3 to 6 again with the same plan, and both
are renewed. If either expires, updates stop until you publish a new one.

## Replace a lost or stolen approver key

Name the new key, and say what it replaces:

```yaml
    approvers:
      - key: alice-new.pub
        replaces: [alice.pub]
```

Without `replaces`, the old key and the new one count as two people until the old
one is gone. If the old public key has gone too, use its ID.

If the online key has to change at the same time, do the approver's first, in a
plan that leaves `online` alone. Publish it, and then change the online key. New
top-level targets need nothing but the top-level keys, so they can go out at once.

## Choose fewer keys

You can set other numbers with `needed`. `prepare` prints what each choice costs:

| Choice | What it costs |
|---|---|
| One root key | If it's lost, nobody can change the signers once the current files need it, and every user reinstalls when the root expires. If it's stolen, the thief can replace everything, for good. |
| Every root key needed, such as two of two | Losing one is the same as losing them all. |
| One top-level key needed | One stolen key can replace every product's signers, until the root keys undo it. |
| `approvals: 0` with no notary | Whoever controls the pipeline can release anything. |
| `approvals: 0` with a notary | A bad release gets out if the notary misses it. |

## What's next

- [`root` reference](../reference/cli/root.md): every flag, the plan's fields and
  what is refused.
- [Spec 0010](https://gitlab.com/phpboyscout/sigillum/-/wikis/specs/0010-release-and-root-commands):
  why changes take two steps.
