---
title: Configuration reference
description: Every configuration key sigillum reads, where config files are looked for, how layers resolve, which SIGILLUM_ variables are read, and what config trust protects.
tags: [reference, configuration, config, layers, environment]
---

# Configuration reference

## Signing is not configurable: it is all flags

Every signing decision is a command-line flag on `sign` or `keys`: backend, key
identifier, public-key path, output path, format and timestamp. The same holds
for `decrypt` and `certificate`. There are no
`sign.*` or `keys.*` configuration keys. Putting them in a config file has no
effect and produces no warning: the file is accepted, and the keys are never
read.

The only AWS-related configuration sigillum honours is whatever the AWS SDK's
own default chain picks up (`AWS_PROFILE`, `AWS_REGION`, `~/.aws/credentials`,
OIDC web identity), plus the AWS KMS backend's `kms-region` setting. Which
region the KMS key is looked up in depends on the command:

| Commands | KMS region comes from | When it is unset |
|---|---|---|
| `sign`, `keys` | `--kms-region`, or `kms-region` in a named instance's selector (`--backend 'aws-kms:prod?kms-region=eu-west-1'`). `AWS_REGION` and the profile's region are not consulted. | `eu-west-2`. An empty value is refused. |
| `decrypt`, `certificate` | The AWS chain: `AWS_REGION`, then `AWS_DEFAULT_REGION`, then the profile's region. There is no flag. | Refused: there is no default region. |

For `sign` and `keys` that region also serves the OIDC web-identity exchange
with STS, because the SDK builds its STS client from the same configuration.
With an SSO profile, the SSO sign-in calls go to the profile's `sso_region`
instead, whichever command runs.

What is configurable is where the [`release`](../cli/release.md) commands find a
TUF repository, and the surrounding framework: logging, self-update, telemetry, and
the GitLab connection that self-update uses.

## Where configuration files are looked for

| Path | Role |
|---|---|
| `/etc/sigillum/config.yaml` | System-wide. |
| `~/.sigillum/config.yaml` | Per-user, and the **writable** target: this is where `config set` lands. |
| `.sigillum.yaml` in the project | Project-local, discovered automatically. Sits above the user's files. Not read when `--config` is passed. See [where a project file is found](#where-a-project-file-is-found). |
| Anything passed to `--config` | Explicit. Repeatable. Read in place of the three files above, none of which is read. |

Only files that **exist** become layers. A non-existent path contributes
nothing and is not a candidate write target, which is why `config set` never
tries to write into `/etc`.

Check what is actually in play:

```bash
sigillum config path   # the resolved files and which one is writable
sigillum config list   # the effective values
```

With no config file anywhere, `config path` reports where a future write would
land and says `no config file is currently loaded`. That is a normal state, because
sigillum needs no configuration to sign anything.

### Where a project file is found

Inside a git repository, sigillum looks for `.sigillum.yaml` in the working
directory and then in each directory above it, up to the repository's root.
Outside a repository it looks only in the working directory.

Two files are passed over, each with a warning that names it:

- one in a temporary directory such as `/tmp`, which is never read, trusted or not
- one that belongs to another user (root aside), until you run
  `sigillum config trust` on it

To use a file kept anywhere else, pass it with `--config`.

## How layers resolve

Highest precedence first:

1. **Command-line flags**, but only flags you actually changed. A flag sitting
   at its default never clobbers a configured value.
2. **Project-local `.sigillum.yaml`**, above the user's files and below flags.
   It is skipped when `--config` is passed.
3. **The config files.** With `--config`, each file passed, a later one above
   an earlier one. Without it, `~/.sigillum/config.yaml` above
   `/etc/sigillum/config.yaml`.
4. **Embedded defaults** shipped in the binary's assets.

## Why `SIGILLUM_LOG_LEVEL` does nothing

There is **no environment-variable layer**. Setting `SIGILLUM_LOG_LEVEL=debug`
changes nothing. The only `SIGILLUM_` variables that are read are those of the
[release keys](#release-keys):

```console
$ SIGILLUM_LOG_LEVEL=debug sigillum config get log.level
info
```

The framework supports an environment layer, but it is only installed when the
tool declares an environment prefix, and sigillum does not declare one. Without
it, no environment variable is consulted for the other keys.

Earlier versions of this page said any setting could be overridden with a
`SIGILLUM_` prefix. That was never true of this binary. Use `--config`, a
project-local `.sigillum.yaml`, or the relevant flag instead.

The environment still matters in two places that are *not* the config store:
the AWS SDK credential chain used by the `aws-kms` backend, and
`SOURCE_DATE_EPOCH` on the minisign signing path.

## Release keys

They say where the [`release`](../cli/release.md) commands find a TUF repository. A
flag wins over the variable, and the variable wins over the key.

| Key | Flag | Variable | What it is |
|---|---|---|---|
| `release.buckets.repository` | `--repository` | `SIGILLUM_RELEASE_BUCKETS_REPOSITORY` | The bucket or folder that clients update from. |
| `release.buckets.staging` | `--staging` | `SIGILLUM_RELEASE_BUCKETS_STAGING` | The bucket or folder that holds a release until it is published. |
| `release.root` | `--root` | `SIGILLUM_RELEASE_ROOT` | A file with the newest root you trust. |

None has a default. A project file can never set them, trusted or not. Otherwise
someone who can edit a repository could point you at buckets of their own.

## Logging keys

| Key | Default | Values | What it does |
|---|---|---|---|
| `log.level` | `info` | `debug`, `info`, `warn`, `error`, `fatal` | Minimum level written to stderr. An unparseable value is ignored and the level is left alone. |
| `log.format` | *(charm console)* | `json`, `logfmt` | Switches the log formatter. Any other value leaves the default human-readable format. |

`--debug` overrides `log.level` for the run regardless of configuration.

## Self-update keys

sigillum checks for a newer release on most invocations and verifies what it
downloads against the signing key embedded in the binary.

| Key | Default in sigillum | What it does |
|---|---|---|
| `update.policy` | `disabled` | `disabled` logs that an update exists; `prompt` asks and continues if declined; `enabled` blocks the command until updated. An unknown value falls back to `disabled`. |
| `update.check_interval` | `24h` | Any Go duration. `0` checks on every invocation. An invalid or negative value falls back to the default. |
| `update.key_source` | `embedded` | Where the verification key comes from. sigillum pins this to `embedded` at build time, rather than the framework's `both`. |
| `update.require_signature` | `true` | Refuse to update unless the release signature verifies. |
| `update.require_checksum` | `false` | Refuse to update unless the checksum manifest verifies. |
| `update.require_external_crosscheck` | `false` | Refuse to update unless the embedded key also matches a WKD-served copy. |
| `update.external_key_email` | *(empty)* | Email whose WKD entry is used for that cross-check. |
| `update.rotation.enabled` | `true` | Let a rotation manifest published with a release change which signing keys are trusted. |

The last check time is recorded in `~/.sigillum/last_checked`; deleting that
file forces the next run to check.

## GitLab keys

The GitLab forge integration is switched on, because sigillum's releases live
on GitLab. `sigillum config list` shows these keys with no config file loaded:

| Key | Default | What it does |
|---|---|---|
| `gitlab.url.api` | `https://gitlab.com/api/v4` | The API base that self-update reaches the release source through. |
| `gitlab.auth.env` | `GITLAB_TOKEN` | The name of the environment variable holding a GitLab token, not the token itself. |
| `gitlab.ssh.key.env` | `GITLAB_KEY` | The name of the environment variable holding the path to an SSH key, for the framework's git operations. No sigillum command runs one. |

None of them affects signing or decryption.

## Telemetry keys

| Key | Default | What it does |
|---|---|---|
| `telemetry.enabled` | *(unset, so off)* | Whether telemetry is collected. |
| `telemetry.consent` | *(unset)* | Records the consent decision. |

## Which keys a cloned repository cannot set

A project-local `.sigillum.yaml` is honoured for workflow-tuning keys (logging,
output, feature toggles) as soon as it is discovered. Security-sensitive keys
are **stripped from that layer** until the file is explicitly trusted:

```bash
sigillum config trust            # trust the project file found from the cwd
sigillum config trust --list     # list trusted project files
sigillum config trust --forget   # revoke
```

The protected set is:

- `gitlab.url.api`, and any other `url` key in a forge's section, `vcs.provider`
  and the whole `direct` section
- `update.require_signature`, `update.require_checksum`,
  `update.require_external_crosscheck`, `update.policy`,
  `update.check_interval`, `update.key_source`, `update.external_key_email`,
  `update.checksum_asset_name`, `update.signature_asset_name`,
  `update.rotation.enabled`
- `telemetry.enabled`, `telemetry.consent`, `telemetry.local_only`, and any
  telemetry `endpoint`, `headers` or `insecure` key
- `ci`
- any key with an `auth` segment, plus `anthropic.api`, `openai.api`,
  `gemini.api`, `azure.api`, `bitbucket.username`, `bitbucket.app_password`
  and `bitbucket.keychain`
- the framework's AI provider and plugin settings, which no sigillum command
  uses

`config.sources` and `release` are stricter still: a project file can never set
them, trusted or not.

A repository you clone must not be able to choose the server your GitLab token
is sent to, weaken self-update verification, or flip telemetry consent, by
shipping a dotfile.

Trust is bound to the file's exact content. Editing a trusted file revokes
trust until you run `config trust` again.

### When `~/.sigillum` is inside a git checkout

If the per-user config directory sits inside a git checkout (a home directory
kept as a dotfiles repository, say), its file may have come from the
repository. The protected keys above are stripped from it, the rest of the
file is still read, and sigillum warns:

```text
WARN  ignoring security-sensitive keys from a user config file inside a git checkout file=/home/you/.sigillum/config.yaml keys=update.policy hint="the file may have come from the repository; set these keys through environment variables or flags"
```

The hint does not fit sigillum. It has no environment layer (see "Why
`SIGILLUM_LOG_LEVEL` does nothing" above), and no flags for `update.*` or
`telemetry.*`. `config trust` does not help either, because it covers only
project-local files.

What works is a config file outside the checkout, passed with `--config`. That
file is read in place of the system, per-user and project-local files, so
nothing is stripped:

```console
$ sigillum --config /srv/sigillum/config.yaml config get update.policy
enabled
```

## Managing configuration from the CLI

| Command | What it does |
|---|---|
| `sigillum config list` | Print every effective key and value. Honours the global `--output json`. |
| `sigillum config get <key>` | Print one value. An absent key fails with `config key "update.policy" not found`. |
| `sigillum config set <key> <value>` | Write to the user's config file, creating it if needed. |
| `sigillum config unset <key>` | Remove a key. |
| `sigillum config path` | Show the resolved file paths and which is writable. |
| `sigillum config edit` | Open the config file in `$EDITOR`. |
| `sigillum config validate` | Check the current configuration. Prints `configuration is valid`. |
| `sigillum config trust` | Trust a project-local file's protected keys. |
| `sigillum config migrate-credentials` | Move literal credentials into env-var references or the OS keychain. |

### `config set` does not check that a key exists

The store is schemaless. `sigillum config set nonsense.key 1` succeeds and
writes the key; nothing reads it. A misspelled key is therefore silent. It
will not error, and it will not take effect. `config list` after a `set` is the
way to catch a typo.

`config --help` suggests running `init <subsystem>` for guided reconfiguration.
That command is **disabled in sigillum** and does not exist; the text comes from
the framework.

## Related

- [CLI reference](../cli/index.md): global flags, including `--config` and
  `--debug`
- [What sigillum does not do](../../explanation/what-sigillum-does-not-do.md)
