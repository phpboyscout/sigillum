---
title: release
description: Reference for sigillum release, the commands a pipeline runs to put a product's releases through a TUF repository. Where the buckets are set, the flags, what is refused and what release stage uploads.
tags: [reference, cli, release, tuf, pipeline]
---

# `release`

Put a product's releases through a TUF repository. None of these commands is offered
to agents over MCP.

```text
sigillum release stage <product> <version> --commit <id> [--dir dist] [--checksums checksums.txt] [--channel stable]
sigillum release sign <product> --backend <backend> --key-id <key> [--role <hash>]
sigillum release await <product> [--role <hash>] [--timeout 45m]
sigillum release publish <product> --backend <backend> --online-key-id <key> [--role <hash>] [--timeout 45m]
sigillum release refresh --backend <backend> --online-key-id <key>
sigillum release status [product]
```

Who may sign each product is read from the repository's signed files, never from a
flag or a setting. To change it, [hold a root ceremony](../../how-to/hold-a-root-ceremony.md).
The design is
[sigillum spec 0010](https://gitlab.com/phpboyscout/sigillum/-/wikis/specs/0010-release-and-root-commands).

## Where the repository is

Every command needs these. They have no defaults.

| Flag | Variable | What it is |
|------|----------|------------|
| `--repository` | `SIGILLUM_RELEASE_BUCKETS_REPOSITORY` | The bucket or folder that clients update from. |
| `--staging` | `SIGILLUM_RELEASE_BUCKETS_STAGING` | The bucket or folder that holds a release until it is published. |
| `--root` | `SIGILLUM_RELEASE_ROOT` | A file with the newest root you trust. Don't take it from the bucket, because the bucket is checked against it. |

You can set them in your own config file too. See the
[configuration reference](../config/index.md#release-keys). A project's
`.sigillum.yaml` can't set them.

A place is a folder, or one of these addresses:

| Service | Address |
|---------|---------|
| Amazon S3, and stores that work like it | `s3://my-bucket?region=eu-west-1` |
| Google Cloud Storage | `gs://my-bucket` |
| Azure Blob Storage | `azblob://my-container` |

Passwords come from each service's usual variables and files. sigillum never makes a
bucket or a folder. One that isn't there is an error, so a mistyped name can't look
like a new repository.

## `release stage`

Work out the product's next role, which is the signed file that lists every release,
and upload it to staging with the archives. Nothing is signed or published.

| Flag | Default | Description |
|------|---------|-------------|
| `--commit` | *(required)* | Full ID of the commit the release was built from. |
| `--dir` | `dist` | Folder with the archives and their checksums file. |
| `--checksums` | `checksums.txt` | Name of the checksums file in that folder. |
| `--channel` | `stable` | Channel to release on. Each has its own newest version. |

The version can start with a `v`, which is dropped.

### Which files are staged

Those in the checksums file whose names end in a platform and a usual archive
extension, such as `mytool_linux_amd64.tar.gz` or `mytool_Darwin_arm64.zip`. Each is
checked against the checksums file, and listed as
`<product>_<version>_<os>_<arch>` with its own extension. Other files, such as
packages and SBOMs, are left out and named in the output.

### What happens to older releases

They stay listed, and so does the version floor. A platform that this release has
nothing for stays on its last version, and the output says so.

The exception is a product that is moving to a notary. Releases that the notary never
signed are dropped from the list. If the signed policy says to keep them, they are
marked as not checked by the notary.

### Running it again

Staging the same release twice uploads only what is missing. If staging already holds
a different change that could be published next, the output warns you and names it.

So a job that ran out of time, or was cut off while publishing, can be run again from the
start. Once the release is published, `release stage` refuses its version.

### What is refused

| Refused | Why |
|---------|-----|
| A repository with nothing published | The root and the top-level targets go out before the first release. |
| A repository that doesn't verify under `--root` | It may not be yours. |
| A product that the top-level targets don't list | Nobody could sign it. |
| A version that is already published, or is below the floor | Clients wouldn't install it. |
| A short commit ID | It could come to mean another commit. |
| An archive that doesn't match the checksums file | It isn't the one that was built. |

## `release sign`

Add the pipeline's signature to the staged change that could be published next.

| Flag | Default | Description |
|------|---------|-------------|
| `--backend` | *(required)* | Signing backend, as for [`sign`](sign.md). Its own flags, such as `--kms-region`, work here too. |
| `--key-id` | *(required)* | The key, as that backend names it. It must be ECDSA P-256. |
| `--role` | *(none)* | Hash of the change you mean, as `release stage` prints it. |

Running it again changes nothing.

### Which change is signed

A change could be next if its version number follows the published one and it hasn't
expired. An interrupted publication can leave a number used, and then the next one up
counts too. If staging holds one, that one is signed. If it holds several, none is, and
the error lists them. sigillum never picks the newest, because another pipeline may
have staged it.

Pass `--role` if anything other than this pipeline can write to staging. Without it,
someone who can replace what was staged could have their own change signed.

### What is refused

| Refused | Why |
|---------|-----|
| A key that the repository doesn't list as the pipeline's | Its signature wouldn't count. |
| An approver's key, or the notary's | They have to look at a change before they sign it. |
| A key that is being replaced | Nothing new may be signed with it. |

## `release await`

Wait until the notary publishes a staged change, or stops it. It is for a product with a
notary, and refuses any other. Use [`release publish`](#release-publish) for those.

It signs and changes nothing, so a job that ran out of time can be run again.

| Flag | Default | Description |
|------|---------|-------------|
| `--role` | *(none)* | Hash of the change you mean. Without it, one is chosen [as for `release sign`](#which-change-is-signed). Always pass it in a pipeline. |
| `--timeout` | `45m` | How long to wait. |

| Code | Meaning |
|------|---------|
| `0` | Published. A release that went out before `await` started is found only if `--role` names it. |
| `1` | It failed, or the repository has an outcome that the notary didn't write for this change. |
| `10` | The notary refused it. The message gives its reason. |
| `11` | Out of time, still waiting for the notary or an approver. |
| `12` | Stopped: an approver braked it, a newer change replaced it, it waited too long, or something else was published first. |

The reason may quote the source under review, so it is printed on one line with any
control characters written out.

## `release publish`

Wait until a staged change has every signature it needs, then publish it. It is for a
repository with no notary.

| Flag | Default | Description |
|------|---------|-------------|
| `--backend` | *(required)* | Signing backend, as for [`sign`](sign.md). Its own flags work here too. |
| `--online-key-id` | *(required)* | The repository's online key, as that backend names it. |
| `--role` | *(none)* | Hash of the change you mean. Without it, one is chosen [as for `release sign`](#which-change-is-signed). Always pass it in a pipeline. |
| `--timeout` | `45m` | How long to wait for the signatures. |

The exit code says what happened:

| Code | Meaning |
|------|---------|
| `0` | Published, now or by an earlier run. It finds an earlier run's release only if `--role` names it. |
| `1` | It failed: a network, configuration or signature problem. |
| `11` | Out of time, still waiting for a signature. Run it again to carry on. |
| `12` | Stopped. Another release took its number, or it expired. Stage it again. |

If two pipelines publish at once, the first wins, and the other ends with code 12. If a
run is interrupted, clients still see the release before it, and running it again
finishes the job.

### What is checked before anything is uploaded

- The signatures, against the repository's signed policy.
- The role's number and expiry, and that each "latest" entry names the newest version.
- The rule that an installed tool applies. So nothing is published that a tool built for
  your policy would refuse.
- Each archive's hash, as it is copied from staging and before it is uploaded.

### What `publish` refuses

| Refused | Why |
|---------|-----|
| A key that the root doesn't list for both the snapshot and the timestamp | Clients would refuse what it signs. |
| A repository where any product has a notary, or is joining one | Only the notary publishes there. |
| Any release while another product's role has expired | No new snapshot can list an expired role. The error names the product. |

## `release refresh`

Sign a new timestamp, which lasts 14 days. Run it every day. Once the snapshot has less
than 15 of its 30 days left, that is signed again too.

| Flag | Default | Description |
|------|---------|-------------|
| `--backend` | *(required)* | Signing backend, as for [`sign`](sign.md). |
| `--online-key-id` | *(required)* | The repository's online key. |

It needs no `--staging`. It refuses the same keys and repositories as `release publish`.

If a product's role has expired when the snapshot is due, the timestamp is still
published, and the command ends with code 1 and names the product.

## `release status`

Show what each product has published, what is waiting, and when the repository's files
expire. It needs no key and changes nothing.

```text
mytool     1.3.2 published, role expires in 61 days
           1.4.0 waiting for 1 approver
timestamp  signed 3 hours ago, expires in 13 days
snapshot   expires in 22 days
targets    expires in 301 days, changed by 2 of its 3 offline keys
root       expires in 301 days, changed by 2 of its 3 offline keys
```

`--staging` is optional here. Without it, nothing that is waiting is shown, so anyone who
can read the repository can use the command.

| What it says | Meaning |
|--------------|---------|
| `waiting for ci, 1 approver` | These signatures are missing. |
| `has every signature, and isn't published yet` | `release publish` or the notary can publish it now. |
| `REFUSED by the notary` | The notary's reason follows. |
| `STOPPED` | An approver braked it, a newer change replaced it, or it waited too long. |
| `UNKNOWN` | The repository has an outcome for it that the notary didn't write. Someone else can write to that bucket. |
| `EXPIRED` | Installed tools refuse to update until the file is signed again. |
| `signed with a key that is being replaced` | The product needs a new release before the old key can be removed. |
| `its new notary hasn't signed a release yet` | The product needs a release that the notary has checked before the notary can be required. |

Name a product to see its notary, its approvals, every version it lists, and the hash of
each change that is waiting.

It doesn't show what a notary found in a change it is holding.
