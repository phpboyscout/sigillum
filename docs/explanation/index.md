---
title: Explanation
description: How sigillum is assembled, why it is a separate tool from gtb, and what it deliberately does not do.
tags: [explanation, architecture, concepts, limitations]
---

# Explanation

Understanding-oriented material: what sigillum is, how it is put together, the
reasoning behind those choices, and where the edges are.

sigillum is a **standalone CLI for signing and for decrypting reports**. On the
signing side it owns no logic: it wires together upstream modules and ships the
backends. On the decryption side it owns one piece, the code that reads an
OpenPGP message, because nothing upstream does. The pages below explain why it
is built this way.

- **[Components & architecture](components/index.md)**: the module stack
  (sigillum → `go/signing` + backends, `go/signing-sigstore` for images, and
  the encryption side beside it) and how the pieces fit together.
- **[Concepts](concepts/index.md)**: why sigillum exists as a separate tool
  from gtb, and the build-time backend blank-import model.
- **[What sigillum does not do](what-sigillum-does-not-do.md)**: the limits.
  No verify command, no key algorithm that serves both signature formats, no
  encrypted private keys, no runtime backend selection, no configurable signing.
- **[Which signing tool?](which-signing-tool.md)**: sigillum beside pgpkms,
  kmspgp, relic, cosign and minisign, and when to choose one of them.

## Where should I start?

- If you are trying to decide whether sigillum fits your pipeline, read
  [Which signing tool?](which-signing-tool.md) and then
  [What sigillum does not do](what-sigillum-does-not-do.md).
- If something failed and you want to know whether it is meant to,
  [What sigillum does not do](what-sigillum-does-not-do.md) lists the refusals
  with their exact error messages.
- If you are changing the code or adding a backend,
  [Components & architecture](components/index.md) has the module boundaries.
