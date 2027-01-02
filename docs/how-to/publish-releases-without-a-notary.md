---
title: Publish releases without a notary
description: How to publish releases through a TUF repository from a CI pipeline with sigillum when no notary checks them, with an approver's signature, a daily refresh, and what you give up without a notary.
tags: [how-to, tuf, release, pipeline, ci]
---

# Publish releases without a notary

Use this to publish a product's releases through a
[TUF](https://signing.go.phpboyscout.uk/explanation/why-tuf/) repository from your
own pipeline. Your pipeline signs each release, a person approves it, and the pipeline
publishes it.

**Don't set this up for a real product yet.** sigillum can't yet renew a product's
signed file, which expires after 90 days, or withdraw a bad release. It has no command
for approving either. All three are still being built.

## What you give up

**Without a notary, your users trust your pipeline.** TUF still stops a mirror, a CDN or a stolen bucket password from
changing what they install. It doesn't stop someone who controls your pipeline.

- **Someone who takes over your pipeline can ship anything to your users,** if you have no approver. That includes anyone who can push
  a protected tag, change a CI job or administer your key service, and any build dependency that turns bad.
- **They can also stop your users updating.** They can set the version floor too high, or publish nothing until the
  timestamp expires.
- **An approver helps, but can't see everything.** Nothing ships without them, so a stolen CI key isn't enough. But they see
  what CI says it built. If the pipeline builds something bad from a good commit, the release looks normal.
- **An approver also depends on sigillum.** They sign with a copy of sigillum. A bad copy could show them one release and sign
  another. With your CI key as well, its maker could ship anything. Building sigillum from source doesn't remove that, but
  you choose the commit.
- **Nobody checks that the program matches its source,** and nobody else reads the change.
- **You may not find out.** There's no public record of what was signed. Your key service's log is the only one, so turn
  it on and set an alert.
- **If your scheduled job stops, updates stop** within 14 days. Installed tools keep working. Have something outside your
  CI watch the age of the timestamp.
- **New releases can be hidden.** With a notary, someone who controls your bucket can hide one for 14 days. Someone who controls your
  pipeline can do it for 90 days if you have an approver, and for up to a year if you don't.

## Before you start

- **A root ceremony,** with `notary: none` for every product. See
  [Hold a root ceremony](hold-a-root-ceremony.md). Publish its two files first.
- **Two keys for the pipeline,** both ECDSA P-256 and in a key service that won't export
  them. One signs the product's releases. The other, the online key, signs the files
  that say what is current. Give the jobs separate access to them.
- **A bucket for the repository,** which your users' tools read, and **one for
  staging,** which they don't.
- **The newest root,** committed to your project or kept somewhere else you trust. Don't read
  it from the bucket.

## The release job

Run this on a protected tag. Set the three places as CI variables:

```yaml
release:
  variables:
    SIGILLUM_RELEASE_BUCKETS_REPOSITORY: s3://example-tuf?region=eu-west-1
    SIGILLUM_RELEASE_BUCKETS_STAGING: s3://example-tuf-staging?region=eu-west-1
    SIGILLUM_RELEASE_ROOT: signing/root.json
  script:
    - sigillum release stage mytool "$CI_COMMIT_TAG" --dir dist --commit "$CI_COMMIT_SHA" > staged.txt
    - cat staged.txt
    - ROLE=$(awk '$1 == "Role" { print $2 }' staged.txt)
    - sigillum release sign mytool --role "$ROLE" --backend aws-kms --key-id alias/mytool-release
    - sigillum release publish mytool --role "$ROLE" --backend aws-kms --online-key-id alias/tuf-online
```

`--role` keeps each step to the release that this job staged. Without it, `sign` and
`publish` take whichever staged release could go out next, and that may be another job's.

`publish` waits 45 minutes for the approver, so that it ends before GitLab's usual
one-hour limit for a job. If time runs out, it ends with code 11. Run the job again once
the approver has signed, and it carries on.

If your plan says `approvals: 0`, it doesn't wait.

## The daily job

Run this on a schedule, every day, from your protected default branch:

```bash
sigillum release refresh --backend aws-kms --online-key-id alias/tuf-online
```

**If this job stops, updates stop within 14 days.** Installed tools keep working, but
refuse to update. Have something outside your CI watch the age of `timestamp.json`.

## Check it

Update an installed copy of your tool before you announce the first release. If the tool
was built to need a notary or an approver that your plan doesn't have, it refuses, and
the error names the setting to change. You can't fix that in copies people already have.

## If it fails

Run `sigillum release status mytool` first. It shows who still has to sign, and what has
expired.

| What you see | What to do |
|--------------|------------|
| `1.4.0 is already published` | An earlier run finished. There is nothing left to do. |
| Exit code 11 | An approver hasn't signed yet. Run the job again once they have. |
| Exit code 12 | Something else was published first, or the release expired. Run the whole job again, from `stage`. |
| `staging has 2` | Two pipelines staged a release. Pass `--role` with the hash that `stage` printed. |
| `a notary publishes this repository` | A product in this repository has a notary, or is getting one. Only the notary may publish here. |

The [reference](../reference/cli/release.md#release-publish) lists everything `publish`
checks.
