---
title: Publish a WKD tree
description: Generate a Web Key Directory tree from your public keys with sigillum keys wkd, and serve it from a dedicated subdomain so verifiers can cross-check your keys against an externally-administered copy.
date: 2026-07-28
tags: [how-to, keys, wkd, signing, openpgp]
authors: [Matt Cockayne <matt@phpboyscout.uk>]
---

# Publish a WKD tree

Web Key Directory (WKD) lets a client fetch your public key from a well-known
URL derived from an email address. It is a **second trust anchor, served from
somewhere other than your code host**: a verifier can fetch the WKD copy and refuse to trust a release
unless the embedded key and the WKD copy agree on the fingerprint. Compromising
just your code host, or just your WKD host, cannot poison verification.

`sigillum keys wkd` generates the directory tree the WKD spec mandates. Hosting
it is a plain static-file deploy.

## Generate the tree

`keys wkd` takes one or more armored public-key files as arguments and emits the
WKD layout:

```bash
sigillum keys wkd \
    --domain phpboyscout.uk \
    --email release-v2@phpboyscout.uk \
    --submission-address release-v2@phpboyscout.uk \
    --output ./wkd-staging \
    rotation-authority.asc signing-key-v2.asc
```

Result (the advanced layout, which is the default):

```
wkd-staging/
└── .well-known/
    └── openpgpkey/
        └── phpboyscout.uk/
            ├── policy                (empty file, required by the spec)
            ├── submission-address    (the email you configured)
            └── hu/<z-base-32-hash>   (binary concatenated keys)
```

A successful run logs each `hu/` bucket's hash and every file written.

### Flags

- `--domain` (required): the DNS domain serving the WKD endpoint. It is the
  **only** required flag.
- `--email` (optional, repeatable): the address(es) to publish. Each `--email`
  gets its own `hu/<hash>` bucket; keys are written in lexicographic fingerprint
  order so the output is reproducible across deploys. **Leave it off** and every
  distinct email found across the input keys is published, which is usually what
  you want. A `--email` that matches no input key is an error:
  `no input key matched --email security@example.org`.
- `--output` (default `./wkd-staging`): the staging directory.
- `--method` (default `advanced`): the URL layout: `advanced` (served from
  `openpgpkey.<domain>`) or `direct` (served from `<domain>`).
- `--submission-address` (default: omitted) controls the optional
  submission-address file. Leave unset to omit it, pass `auto` to use the first
  `--email`, or pass an explicit address to override.

### The `openpgpkey.` subdomain

The `openpgpkey.<domain>` host in the advanced layout is fixed by the WKD spec.
Every WKD client hardcodes that prefix when building the lookup URL, so you do
not choose it. Verifier configuration on the consumer side only ever takes the
**email**; the hostname falls out mechanically.

## Deploy

The staging directory is a plain static tree. Deploy it to any static host that
serves the `.well-known/openpgpkey/...` paths over HTTPS. For a Cloudflare Pages
Direct Upload, for example:

```bash
export CLOUDFLARE_API_TOKEN=...   # a Pages-Edit-scoped token
wrangler pages deploy ./wkd-staging \
    --project-name=openpgpkey-phpboyscout-uk \
    --branch=main \
    --commit-dirty=true
```

To keep the WKD trust anchor independent of your code host and your KMS, host it
on an account and domain distinct from both.

## Verify the round-trip

```bash
gpg --auto-key-locate clear,wkd --locate-keys release-v2@phpboyscout.uk
```

`--locate-keys` prints one key. To see every key the address serves, list
them, and check each fingerprint against what `keys mint` / `keys generate`
reported and what you embedded in the verifying tool:

```bash
gpg --list-keys release-v2@phpboyscout.uk
```

A direct HTTP fetch of the logged `hu/<hash>` path also works for spot-checking.

## Per-rotation re-deploy

When you mint a new key, re-run `keys wkd` against the new public-key file set
(plus any keys you keep serving) and redeploy.

Publish a rotated key under a new address (`release-v2@` after `release@`),
and tell verifiers to switch. gpg keeps only the keys whose user ID matches the
address it looked up, so the new key appears at the old address only if it
carries that user ID too. Adding one means certifying it with the new key. If
the old address's bytes are pinned, as a canary might pin them, changing them
also breaks that pin. The tree is fully reproducible
from the `.asc` files, so there is no manual surgery on the host.

**Keep a retired key in the tree, and don't publish a revocation for it.** Tools
built on [`go/signing-openpgp/verify`](https://gitlab.com/phpboyscout/go/signing-openpgp)
refuse every release a revoked key signed, however old. From v0.2.1 of that library,
a revocation published only in the directory is enough. The reason in the
revocation makes no difference: "retired" and "superseded" do the same as
"compromised". Revoke a key only if it was stolen, or you can't rule that out.

## What WKD does not cover

WKD publishes **OpenPGP** keys. The minisign public keys that cargo-binstall and
rtb-update pin are not OpenPGP and have no WKD representation. They are
published as plain files by
[`keys publish`](sign-an-artefact-for-rust-consumers.md#publish-the-public-key),
which writes into the same staging directory so one deploy covers both.

## Related

- [Generate or mint a signing key](generate-or-mint-a-signing-key.md)
- [Sign a release artefact](sign-a-release-artefact.md)
- [Sign an artefact for Rust consumers](sign-an-artefact-for-rust-consumers.md)
- [`keys` command reference](../reference/cli/keys.md)
