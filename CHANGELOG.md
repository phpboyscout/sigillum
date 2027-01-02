# Changelog

## [v0.10.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.10.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.9.5...v0.10.0)

### Notes

- Agents can no longer overwrite files through sigillum's MCP server. keys generate and keys generate-image don't take --force over MCP any more. It still works on the command line.

- sigillum root is new. It makes the offline keys of a TUF repository and signs the root and the top-level targets, which say who may sign each product's releases. It never uses the network. See the how-to guide "Hold a root ceremony". sigillum can't publish these files yet.

- pkg/countersign is new. It holds the signed documents that the approvers of a release and a notary exchange. No command uses it yet.

### Features

- stop agents overwriting files through the key generators ([96abea6](https://gitlab.com/phpboyscout/sigillum/-/commit/96abea6dd2b0c3aaaf16bce4ace220600762e20c))
- add the root commands for a TUF repository's offline keys ([b525f8d](https://gitlab.com/phpboyscout/sigillum/-/commit/b525f8dce71b8428d1ecdbae969011330cf16b00))
- add the documents that approvers and a notary exchange ([1b020c5](https://gitlab.com/phpboyscout/sigillum/-/commit/1b020c5f8fd491f3b090d00a61c4425b65999f33))

### Bug Fixes

- refuse a pipeline's key as one of the offline keys ([6c7d8ba](https://gitlab.com/phpboyscout/sigillum/-/commit/6c7d8babc5cdd318ac65d2c6a5b2946db00b4c67))

## [v0.9.5](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.9.5)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.9.4...v0.9.5)

### Bug Fixes

- **deps**: update go modules ([1973070](https://gitlab.com/phpboyscout/sigillum/-/commit/1973070fbd078895898fe9aebc2d5c233df1f2a6))

## [v0.9.4](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.9.4)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.9.3...v0.9.4)

### Bug Fixes

- **deps**: update module gitlab.com/phpboyscout/go/signing to v0.16.12 ([9f249c9](https://gitlab.com/phpboyscout/sigillum/-/commit/9f249c9eed8c1e2661a62327a9a48acc547e6453))

## [v0.9.3](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.9.3)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.9.2...v0.9.3)

### Notes

- Release archives no longer record who built them. Every file in one is owned by root and dated to the release commit.

### Bug Fixes

- **deps**: update go modules ([3359ab9](https://gitlab.com/phpboyscout/sigillum/-/commit/3359ab9531ccf1ac8ab1e12e981c81ba0d37aed2))
- **release**: give release archives fixed file details ([3c144b6](https://gitlab.com/phpboyscout/sigillum/-/commit/3c144b637c6b3471a84164c86da63bd935109e27))

## [v0.9.2](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.9.2)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.9.1...v0.9.2)

### Notes

- Security fix. A `.sigillum.yaml` in a project could send your GitLab token to another server when sigillum checked for updates (every release up to v0.9.1). sigillum now ignores a forge address in a project file until you run `sigillum config trust`. If you ran sigillum in a folder you didn't trust with `GITLAB_TOKEN` set, replace that token. `update.check_interval` and `ci` in a project file now need trust too. A project file is looked for no higher than the repository's root, only in the working directory outside a repository, and never in a temporary directory.

### Bug Fixes

- **deps**: move to go-tool-base v0.59.0 ([5ec0844](https://gitlab.com/phpboyscout/sigillum/-/commit/5ec08440fafb82e559465deec0d10c93f0f2d357))

## [v0.9.1](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.9.1)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.9.0...v0.9.1)

### Bug Fixes

- **deps**: update go modules ([416c053](https://gitlab.com/phpboyscout/sigillum/-/commit/416c053e26b9cececc7cd20857e9b8fb056e64c2))

## [v0.9.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.9.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.8.2...v0.9.0)

### Notes

- Signing an image again with `sigillum sign image` no longer downloads the signatures already there. A malformed signature image is refused with an error that names the problem.

- `sigillum decrypt` warns that a message may be signed when it could not read everything after the report. The report is still recovered.

- One good signature is enough for `sigillum update` only when every signature in the file uses an accepted hash (SHA-256 or stronger) and there are no more than 16.

- `sigillum decrypt` opens a message sent to a certificate whose only encryption subkey has since expired or been revoked, and warns about it. It does not stop with an error, whatever another note in this release says. `--output -` on a terminal shows control characters as codes, just as leaving `--output` out does.

- `keys rotate` also checks a `--revoke` that the previous manifest already holds. If it matches no known key, the key you meant is still trusted. To carry an earlier revoke forward, leave `--revoke` out.

- `sigillum certificate` now checks the finished certificate and writes nothing if it can't be used. It also refuses a `--signed-at` in the future, because nobody could encrypt to that certificate until then.

- `sigillum decrypt` now shows control characters as codes when it prints a report to a terminal. Pipes and `--output` still get the report exactly as sent.

- `sigillum decrypt` now warns when a message is signed, because it does not check the signature. Don't take the sender's name as proof of who wrote it.

- `sigillum decrypt` now stops with a clear error when a certificate's only encryption subkey has expired or been revoked and its details can't be read. Before, it said the message was addressed to somebody else.

- `keys generate` and `keys mint` warn when the key is too weak for self-update to accept, which is RSA below 3072 bits.

- `keys rotate` warns when a `--revoke` names a key that is already revoked from a different date. The first date stays.

- `keys rotate` refuses a `--revoke` that matches no `--anchor` key and no key the previous manifest added. Pass `--allow-unknown-key` to go ahead anyway. Without `--anchor` it can't check, so it only warns.

- `keys publish` refuses to move a published key out of `revoked`, or from `retired` to `active`. A job that republishes a retired or revoked key must pass that status. `sigillum update` accepts a release signed by two keys when either signature is good. Minisign signing refuses a file or project name that holds a tab or is not valid UTF-8. A signature or certificate that does not verify under the key that made it is no longer written.

- New command, `sigillum revoke`. It signs a revocation list, so that installed copies of a tool stop trusting a plugin signing key, a plugin build or a version of the tool. It needs an Ed25519 key and a terminal.

- `sign` now refuses an `--output` that is a symbolic link or a device such as `/dev/stdout`. It used to write through it. A run that fails also leaves the previous signature as it was.

- `sign`, `keys mint` and `keys minisign` now refuse an `--output` that names the key they are using.

- `keys minisign` is no longer an MCP tool. It still runs on the command line.

- `decrypt` now stops when it cannot write the report. It could carry on with another key and leave the start of the report twice in the output.

- `decrypt` now refuses a message that holds more than 1 MiB of data besides the report itself. No ordinary sender produces one.

- `keys wkd` keeps the key of every email that shares a file name, accepts public keys only, and replaces each file whole. `keys publish` writes nothing when it refuses a key. `--backend local` reads the EC key file that `openssl ecparam -genkey` writes. `keys rotate` refuses to sign a manifest too large for a tool to read.

### Features

- **decrypt**: show control characters as codes on a terminal ([e8da004](https://gitlab.com/phpboyscout/sigillum/-/commit/e8da0041af2a6a2314093c4f7dfc45ca97b074f6))
- **decrypt**: warn when a message carries a signature ([10bd07d](https://gitlab.com/phpboyscout/sigillum/-/commit/10bd07d18d69add24a500547bff38bba7e9f7272))
- **keys**: refuse to revoke a fingerprint that matches no known key ([3df1283](https://gitlab.com/phpboyscout/sigillum/-/commit/3df12837ec8d2eb2bec90bc96923b9161adfc27a))
- issue a signed plugin revocation list with revoke ([cc004ca](https://gitlab.com/phpboyscout/sigillum/-/commit/cc004ca3ea5058975e072dbcc4821736e6f98022))

### Bug Fixes

- **deps**: move to signing-sigstore v0.1.2 ([bc40ab3](https://gitlab.com/phpboyscout/sigillum/-/commit/bc40ab310d21c5354a8fbb500340fc6d88b34fcc))
- **decrypt**: warn when the rest of a message could not be read ([87ff039](https://gitlab.com/phpboyscout/sigillum/-/commit/87ff0394eb5885a1031d9cec6826dd2428c8c645))
- **decrypt**: drop an error that an expired subkey can no longer cause ([5c5c618](https://gitlab.com/phpboyscout/sigillum/-/commit/5c5c6183581ba93ef715abbfb7611fb25c35074e))
- **decrypt**: notice every signature a message carries ([98ef185](https://gitlab.com/phpboyscout/sigillum/-/commit/98ef1854b7a478ef1048e27659d9835cfa812ddf))
- **keys**: refuse a repeated revoke that matches no known key ([782273f](https://gitlab.com/phpboyscout/sigillum/-/commit/782273fea9da8ba6f40c2825ba069c8788c020e3))
- **certificate**: check the certificate before writing it ([9974fff](https://gitlab.com/phpboyscout/sigillum/-/commit/9974fff69774d21928363bede22993ed5bc85279))
- **decrypt**: say when the certificate has no usable encryption subkey ([2bc268f](https://gitlab.com/phpboyscout/sigillum/-/commit/2bc268f05b829a7ee85a4c3943590691c260fae0))
- **keys**: warn when a new key is one that self-update refuses ([ed66d5b](https://gitlab.com/phpboyscout/sigillum/-/commit/ed66d5bf11df0c2854289b1522583afc7bfaafc4))
- **keys**: say when a repeated revoke in rotate keeps its first date ([ff53f02](https://gitlab.com/phpboyscout/sigillum/-/commit/ff53f02dcadc589c886d970e02a372b2cdf2bc13))
- **deps**: move to the latest signing and encryption releases ([49bb647](https://gitlab.com/phpboyscout/sigillum/-/commit/49bb6470b2729b1bb083f3e4146c23260fe4c7df))
- **sign**: write the signature through a staged file ([c48f668](https://gitlab.com/phpboyscout/sigillum/-/commit/c48f6689135771fa754acfed68aca4ec8cbdbbfa))
- **sign**: refuse an output that is one of the keys ([56a33fb](https://gitlab.com/phpboyscout/sigillum/-/commit/56a33fb8f1aa05ad1b31669c2901b04569283233))
- **mcp**: withhold keys minisign ([bcf4374](https://gitlab.com/phpboyscout/sigillum/-/commit/bcf4374d9f41e30d9a141e691ab33bf039ba4909))
- **decrypt**: try each session key once, and stop when the output fails ([e4e68c9](https://gitlab.com/phpboyscout/sigillum/-/commit/e4e68c939088c6b15bba036f969c524df364e5cf))
- **decrypt**: bound everything read from a message, not only the report ([ff15e84](https://gitlab.com/phpboyscout/sigillum/-/commit/ff15e849aba5708b17171430dd8818bb459ad475))
- **deps**: move to go/signing v0.16.8, signing-openpgp v0.2.1 and signing-trust v0.3.0 ([7fcb3c3](https://gitlab.com/phpboyscout/sigillum/-/commit/7fcb3c37877da133a358030c1e0f22f90d394c76))
- **deps**: update go modules ([044ed7a](https://gitlab.com/phpboyscout/sigillum/-/commit/044ed7ac27d9f5de399e8780489bda11c1729d65))

### Other

- **signcmd**: share the signed document writer ([d6674ab](https://gitlab.com/phpboyscout/sigillum/-/commit/d6674ab72b7d650aa559a0a1a6d2d9b7a2f7187a))

## [v0.8.2](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.8.2)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.8.1...v0.8.2)

### Bug Fixes

- **deps**: update go modules ([9bfca60](https://gitlab.com/phpboyscout/sigillum/-/commit/9bfca606e67657b8ac7342844ad7b96dee0c7557))
- **deps**: update module gitlab.com/phpboyscout/go/signing to v0.16.5 ([2e3e7b0](https://gitlab.com/phpboyscout/sigillum/-/commit/2e3e7b0444e8f0e570c17e0004fed7bd7f6d9492))
- **deps**: update go modules ([2990f40](https://gitlab.com/phpboyscout/sigillum/-/commit/2990f4086cff86b1d01f1ddebe25786f86f62057))

## [v0.8.1](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.8.1)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.8.0...v0.8.1)

### Bug Fixes

- **deps**: update go modules ([c0f3351](https://gitlab.com/phpboyscout/sigillum/-/commit/c0f33510b0057c4ec2a5c9b88f6150e22060d733))
- **deps**: update go modules ([2fc1740](https://gitlab.com/phpboyscout/sigillum/-/commit/2fc174013395b4188c54b1cd90f5458218d1cbad))
- **deps**: update go modules ([de4042b](https://gitlab.com/phpboyscout/sigillum/-/commit/de4042bc376baddf63e087384c09d7cabfa7a378))
- **deps**: update module gitlab.com/phpboyscout/go/forge-gitlab to v0.33.5 ([7ff508b](https://gitlab.com/phpboyscout/sigillum/-/commit/7ff508b8bc22f41e644f1eff63d7ce926ca67a42))
- **deps**: take golang.org/x/net v0.64.0 for GO-2026-7051 and GO-2026-7052 ([c0bdca2](https://gitlab.com/phpboyscout/sigillum/-/commit/c0bdca2a168a8db9151e6f53c7a86456f10fffa2))
- **deps**: update go modules ([c130755](https://gitlab.com/phpboyscout/sigillum/-/commit/c1307556efd751fd99688af080c386a38eacdc0d))
- **deps**: update go modules ([20576b2](https://gitlab.com/phpboyscout/sigillum/-/commit/20576b2b1a36be857c44471591e36b6383e4ee30))
- **deps**: update go modules ([c71cf2c](https://gitlab.com/phpboyscout/sigillum/-/commit/c71cf2c72a79a15ab24ad8a22a8ef30d567107fc))

## [v0.8.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.8.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.7.1...v0.8.0)

### Notes

- doctor gains an Update signatures check, which confirms that self-update refuses an unsigned release.

- The linux and windows release binaries are now reproducible from the tag. "Rebuild a sigillum release" in the how-to guides shows how to check one against your own build. The darwin binaries are notarised after the build, so they are compared with the signature removed.

- `keys rotate --reason scheduled` now works after a compromise. The carried revokes stay in the manifest, and only a revoke the previous manifest doesn't already carry needs `--reason compromise`. An updater built on go/signing v0.15.x or earlier refuses a scheduled manifest that carries a revoke, so keep `--reason compromise` while such binaries are still installed.

### Features

- **keys**: let a scheduled manifest carry an earlier revoke ([9076fe8](https://gitlab.com/phpboyscout/sigillum/-/commit/9076fe804194c04e10024d8724848a9473861b12))

### Bug Fixes

- **deps**: take go-tool-base v0.58.0 and signing-trust v0.2.0 ([001678d](https://gitlab.com/phpboyscout/sigillum/-/commit/001678d76c521ce4047ac784f66509a2349d762f))
- **release**: make the release build reproducible ([743ae42](https://gitlab.com/phpboyscout/sigillum/-/commit/743ae42a85a705a1aacdbd5cb7509cc3db781759))
- **deps**: update module github.com/spf13/afero to v1.16.1 ([410af41](https://gitlab.com/phpboyscout/sigillum/-/commit/410af41a892db7bd6024bef3547617aab350f007))
- **deps**: update go modules ([c3e6a4a](https://gitlab.com/phpboyscout/sigillum/-/commit/c3e6a4a890fa3260335c1841664556238a610ed4))
- **keys**: refuse adding a key the previous manifest revoked ([8db5866](https://gitlab.com/phpboyscout/sigillum/-/commit/8db5866f020f62488b3faa7c839bfe88290d91c0))
- **deps**: update module github.com/spf13/afero to v1.16.0 ([581d883](https://gitlab.com/phpboyscout/sigillum/-/commit/581d8837e0d25902910df2c95cf8b49d68ad797c))
- **deps**: set the self-update signing posture on the tool, as gtb v0.56 asks ([fa7eb9e](https://gitlab.com/phpboyscout/sigillum/-/commit/fa7eb9e07824af1cdedb7a795a9391d73b2dd348))
- **deps**: import the split signing modules go/signing v0.16 points to ([3b0811b](https://gitlab.com/phpboyscout/sigillum/-/commit/3b0811bc2ce8e0c36d7f40a68f955b07b3584087))
- **deps**: update go modules ([df7e4e5](https://gitlab.com/phpboyscout/sigillum/-/commit/df7e4e595614107a767cf547e07f60dc3d35529e))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.55.1 ([f64cb63](https://gitlab.com/phpboyscout/sigillum/-/commit/f64cb630c9e64306583deffd23f41d31a7ce83eb))

## [v0.7.1](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.7.1)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.7.0...v0.7.1)

### Bug Fixes

- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.54.0 ([bb69ee7](https://gitlab.com/phpboyscout/sigillum/-/commit/bb69ee737c08b2c09e0a23c1f04388f65ef5bd10))

## [v0.7.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.7.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.6.0...v0.7.0)

### Notes

- keys generate and keys mint now refuse a --created outside 1970-01-01 to 2106-02-07 UTC with "creation time is outside 1970-01-01 to 2106-02-07 UTC, the range an OpenPGP timestamp holds", and sign refuses a signature dated before its key. Before, the key was written and the first signature failed with "no valid signing keys", or the key silently recorded a different creation time.

- To verify a downloaded release, fetch the release key over WKD from release-v2@phpboyscout.uk, not release@, and check that gpg --verify reports primary key fingerprint E969 F9AB 1678 97D8 76B6 A93A A44A 36F8 D7AC F36D. The README's Install section has the steps.

- `sigillum mcp start` now serves a fixed set of commands as MCP tools over stdio: changelog, version, doctor, doctor report, config list/path/validate, and keys generate, generate-image and minisign. Signing, minting, rotating, publishing, decrypting, certificate, config get and every config change, docs and update are withheld and stay CLI only. `mcp stream` refuses to run for now. The key generators can overwrite files, so run an agent from an account that cannot write your trust keys; see docs/reference/cli/mcp.md.

### Features

- **mcp**: serve a read-mostly tool surface over stdio ([811c418](https://gitlab.com/phpboyscout/sigillum/-/commit/811c4185cf78fe3754c53bdfd1f79bb825a2b32a))

### Bug Fixes

- **deps**: update go modules ([845bf7f](https://gitlab.com/phpboyscout/sigillum/-/commit/845bf7f1c2c7de02b4620e1a35e200207ee95693))
- **deps**: update module gitlab.com/phpboyscout/go/forge-gitlab to v0.32.2 ([3a9799b](https://gitlab.com/phpboyscout/sigillum/-/commit/3a9799b9bd2cbdebd3ed44108c8aede08451a009))
- **deps**: take go/signing v0.15.2 ([18248fb](https://gitlab.com/phpboyscout/sigillum/-/commit/18248fb28e9b07ae170605456054147046471b4e))

## [v0.6.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.6.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.9...v0.6.0)

### Notes

- An empty `--kms-region` is now refused, rather than left for the AWS SDK to fill in.

- If `~/.sigillum` sits inside a git checkout (a dotfiles repository, for example), sigillum now ignores the security-sensitive keys in its config file (self-update verification and policy, telemetry consent, credentials) and logs a WARN. The WARN suggests environment variables or flags, but sigillum has none for these keys. Put them in a file outside the checkout and pass it with `--config` instead.

- New `sigillum keys rotate` issues a signed rotation manifest (`rotate-keys.json` and `rotate-keys.json.minisig`) from an Ed25519 rotation authority held by any signing backend. It carries the previous manifest forward and guards the epoch. Given the binaries' keys with `--anchor` and `--anchor-only`, it also refuses a manifest an updater would refuse against them; without them it checks only the rules that need no keys. It refuses an `--add` file holding private key material. See the how-to "Issue a rotation manifest". Nothing existing changes.

- `keys generate` now writes both halves or neither, and refuses `--output` and `--private-output` that resolve to one file however they are spelt. Under `--force` it replaces a symlink at an output path rather than writing through it, as `keys generate-image` does. Its write errors no longer start with `writing private-half output` or `writing public-half output`, so a log filter on either prefix needs changing to the error kind, which is unchanged.

- New `sign image` signs a container image by digest and pushes the signature to its registry in both cosign forms (legacy `.sig` tag and Sigstore bundle referrer), with no transparency log; verify with `cosign verify --key <pub> --insecure-ignore-tlog`. New `keys generate-image` writes an ECDSA P-256 keypair for tests and local registries. A file literally named `image` is now signed as `sign ./image`.

- `sign` and `keys` are now sigillum's own commands and no longer come from go/signing-cli. Flags, defaults, exit codes and error text are unchanged. Under `--force`, `keys generate`, `keys mint` and `keys minisign` now replace an existing output file by rename instead of overwriting it in place. A symlink at the output path is replaced rather than followed, a hard link to the old file keeps the old contents, and the new file takes the ownership of the user who ran the command.

### Features

- **keys**: issue a signed rotation manifest with keys rotate ([fa10b9b](https://gitlab.com/phpboyscout/sigillum/-/commit/fa10b9bd908870b51c85e477de971c8a7f00d490))
- **sign**: sign container images, and generate image-signing keys ([ee36880](https://gitlab.com/phpboyscout/sigillum/-/commit/ee36880505c15755e885f3ff5aac651a086bf581))
- **sign**: serve sign and keys from sigillum's own commands ([fc2f29a](https://gitlab.com/phpboyscout/sigillum/-/commit/fc2f29ae0ee05a23aa5321ed7fc908299d211762))

### Bug Fixes

- **deps**: update go modules ([e1266e5](https://gitlab.com/phpboyscout/sigillum/-/commit/e1266e532b080dac20d268f6dfcf5e45d3cd5690))
- **keys**: check adds carried from --previous for private key material ([96bc9c3](https://gitlab.com/phpboyscout/sigillum/-/commit/96bc9c35e8d542dda70722318bcd1d276aaa421d))
- **deps**: update go modules ([073c7ab](https://gitlab.com/phpboyscout/sigillum/-/commit/073c7abbdf7ab9d31c163b00f22525922a7ccc89))
- **keys**: report a replaced private half even when both paths match ([2790f17](https://gitlab.com/phpboyscout/sigillum/-/commit/2790f17806021f8e912ecb302def50a31f94fac5))
- **keys**: write a generated keypair as a pair ([0fb4e41](https://gitlab.com/phpboyscout/sigillum/-/commit/0fb4e41f7fd123ba0f5094c636021bb68f519621))
- **deps**: update go modules ([eef6406](https://gitlab.com/phpboyscout/sigillum/-/commit/eef64067a2b3598de5f5cb52fea41c6581be71d4))
- **deps**: update go modules ([4eba3e1](https://gitlab.com/phpboyscout/sigillum/-/commit/4eba3e13d20456c2758d797ffb348179cd6eee82))
- **deps**: update go modules ([e595c38](https://gitlab.com/phpboyscout/sigillum/-/commit/e595c389c0c6b6dcbd6f3a2b10e54a8bb2756acb))

## [v0.5.9](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.9)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.8...v0.5.9)

### Notes

- `sigillum sign --backend` no longer prints a selector setting's key in an error unless the key looks like a flag name, because the key may be a pasted credential. Such a setting is named by its position, with the valid keys listed.

### Bug Fixes

- **deps**: update go modules ([89abdea](https://gitlab.com/phpboyscout/sigillum/-/commit/89abdeae6b206152484de8bf2e1cd3df3f2cf34c))
- **deps**: take go/signing-cli v0.6.5 ([bff7db7](https://gitlab.com/phpboyscout/sigillum/-/commit/bff7db71fca57af118b986726a38010db689df06))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.50.4 ([c6fd968](https://gitlab.com/phpboyscout/sigillum/-/commit/c6fd968db8bfd64ad7b3bbeea099033589fbdf3b))

## [v0.5.8](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.8)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.7...v0.5.8)

### Bug Fixes

- **deps**: take go-tool-base v0.50.3 ([0c371a8](https://gitlab.com/phpboyscout/sigillum/-/commit/0c371a8e22a2006844e72a94205a50e645525b38))
- **deps**: update go modules ([1175e81](https://gitlab.com/phpboyscout/sigillum/-/commit/1175e81759934848ecbd802f025aa7c31717b7f5))
- **deps**: update phpboyscout modules ([18540d0](https://gitlab.com/phpboyscout/sigillum/-/commit/18540d02ad7b89b9087459331d0478335302835f))
- **deps**: update phpboyscout modules ([e20dca7](https://gitlab.com/phpboyscout/sigillum/-/commit/e20dca7eade7f4ba8b968e410b05a5489cb8946a))

## [v0.5.7](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.7)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.6...v0.5.7)

### Bug Fixes

- **deps**: update module gitlab.com/phpboyscout/go/forge-gitlab to v0.31.0 ([0639739](https://gitlab.com/phpboyscout/sigillum/-/commit/06397395b7dbb134c331c3ad13844c32c4937e6f))
- **ci**: keep go-cross-arch on Linux amd64 runners ([dfce635](https://gitlab.com/phpboyscout/sigillum/-/commit/dfce635337ca6c270b061c3362eec9b89cbabded))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.50.0 ([f202a5b](https://gitlab.com/phpboyscout/sigillum/-/commit/f202a5b2710d1f32b24f7f5aeda34459c1edce71))
- **deps**: update module gitlab.com/phpboyscout/go/forge-gitlab to v0.29.0 ([795b22d](https://gitlab.com/phpboyscout/sigillum/-/commit/795b22df214df354526a1338d4ef37070f529e26))
- **deps**: take golang.org/x/net v0.62.0 for GO-2026-6860 and GO-2026-6866 ([c71afa4](https://gitlab.com/phpboyscout/sigillum/-/commit/c71afa496cb054cb7daae304e6de445b066fee23))
- **deps**: update go modules ([0b5f406](https://gitlab.com/phpboyscout/sigillum/-/commit/0b5f40609878bd9bf5c0b498db646d56f666c784))
- **deps**: update module gitlab.com/phpboyscout/go/forge-gitlab to v0.28.0 ([bfb3510](https://gitlab.com/phpboyscout/sigillum/-/commit/bfb351088750aa1981a661450935447521504d57))

## [v0.5.6](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.6)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.5...v0.5.6)

### Notes

- `sigillum update` now refuses a release whose signature is missing or does not verify against the embedded key, instead of installing it.

### Bug Fixes

- **deps**: update go modules ([42d4160](https://gitlab.com/phpboyscout/sigillum/-/commit/42d416099930e74743c94045bae36346e5213227))
- **update**: refuse a self-update that carries no valid signature ([63ec3a0](https://gitlab.com/phpboyscout/sigillum/-/commit/63ec3a0d66fbbd14fa9d3e08cdd27e554c06c8e8))
- **deps**: take go-tool-base v0.48.0 ([190c17c](https://gitlab.com/phpboyscout/sigillum/-/commit/190c17ccbb6214a92e536a4e123fc8152fc84489))
- **deps**: update go modules ([71bd3a3](https://gitlab.com/phpboyscout/sigillum/-/commit/71bd3a3024bcd44d27518eb0ddb18ce1ce9b62fa))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.47.0 ([059a61b](https://gitlab.com/phpboyscout/sigillum/-/commit/059a61b33431b8d4c31634ab7577e801ba4d8e8f))

## [v0.5.5](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.5)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.4...v0.5.5)

### Bug Fixes

- **deps**: take config@v0.21.1, forge-gitlab@v0.24.2, transport@v0.6.4 ([da82b0a](https://gitlab.com/phpboyscout/sigillum/-/commit/da82b0aa0bf3a6ea06235f032fe84c031a115a0b))
- **deps**: update go modules ([b864ea1](https://gitlab.com/phpboyscout/sigillum/-/commit/b864ea1fff91f1f7ae77f00f1affd7ecc58f496c))

## [v0.5.4](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.4)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.3...v0.5.4)

### Bug Fixes

- **sign**: defer the armored OpenPGP key refusal to go/signing ([2e63fbe](https://gitlab.com/phpboyscout/sigillum/-/commit/2e63fbed19b34fc99139d3c5a3d37f8b9ff3a1c4))

## [v0.5.3](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.3)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.2...v0.5.3)

### Notes

- `sigillum sign --backend local` given an armored OpenPGP secret key, such as the default private half of `keys generate --algorithm ed25519`, now fails with "unsupported key type" and names the lane that takes the key, instead of "no PEM block found in file".

- Rebuilt on Go 1.27.2 to pick up its standard-library security fixes.

### Bug Fixes

- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.46.0 ([79e25a6](https://gitlab.com/phpboyscout/sigillum/-/commit/79e25a6036a865657baccec49340bba0d47263fa))
- **sign**: refuse an armored OpenPGP secret key by its key type ([5026c12](https://gitlab.com/phpboyscout/sigillum/-/commit/5026c12fa8c39ace2da6f051d1d0610cf3b02829))
- **deps**: build with Go 1.27.2 and golang.org/x/net v0.60.0 ([fd40362](https://gitlab.com/phpboyscout/sigillum/-/commit/fd4036263b553e1faae1fe1441ebd8c2c7341b74))

## [v0.5.2](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.2)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.1...v0.5.2)

### Notes

- Releases are announced to the estate's release feed and to Discord.

### Bug Fixes

- **deps**: update module github.com/protonmail/go-crypto to v1.5.2 ([b0b3f2b](https://gitlab.com/phpboyscout/sigillum/-/commit/b0b3f2b578b2e548061d3ea69aa1873a0ab19d13))
- **deps**: update module github.com/protonmail/go-crypto to v1.5.1 ([ea290af](https://gitlab.com/phpboyscout/sigillum/-/commit/ea290af798e84cb329262ce64655ea1d3de24981))
- **deps**: update module github.com/protonmail/go-crypto to v1.5.0 ([364c408](https://gitlab.com/phpboyscout/sigillum/-/commit/364c408ed6428a5ec2e1904deba49b99e2b97b6e))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.45.3 ([eb34e0a](https://gitlab.com/phpboyscout/sigillum/-/commit/eb34e0a0291493bec4db6aeda614b674e434b7ab))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.45.2 ([779bdb4](https://gitlab.com/phpboyscout/sigillum/-/commit/779bdb4c55e68146a47fbff9449562695c30d736))

## [v0.5.1](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.1)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.5.0...v0.5.1)

### Other

- **gtb**: regenerate against go-tool-base v0.44.0 ([a3b1b70](https://gitlab.com/phpboyscout/sigillum/-/commit/a3b1b706b9e02ea0ef88d6a6198b86229e15cbc0))

## [v0.5.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.5.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.4.2...v0.5.0)

### Notes

- Release archives are now published to https://pkg.phpboyscout.uk/sigillum/<tag>/ and the release links point there; GitLab's package registry no longer receives new releases.

### Features

- **release**: publish archives to the release store, not the package registry ([712297b](https://gitlab.com/phpboyscout/sigillum/-/commit/712297b204874cc8d08b5db9833bfa5031288e39))

## [v0.4.2](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.4.2)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.4.1...v0.4.2)

### Notes

- `sigillum sign` now works in released binaries. Every published release to date shipped without any signing backends compiled in, so `sign` failed with "no backends are registered" whatever `--backend` was given — the release build compiled `cmd/sigillum/main.go` alone rather than the package, which excluded the file that registers them. Installing from source with `go install` was unaffected and remains so. `decrypt` was excluded by the same mechanism and is also restored.

### Bug Fixes

- **release**: build the package, so the signing backends are registered ([0ac89e2](https://gitlab.com/phpboyscout/sigillum/-/commit/0ac89e27acf647d5266a34c36b24b80c7ac6ce5e))
- **deps**: update module gitlab.com/phpboyscout/go/signing to v0.8.2 ([bd84e35](https://gitlab.com/phpboyscout/sigillum/-/commit/bd84e358f9e986760fc7da6edd4e9c2bb49c809a))
- **deps**: bump grpc to v1.83.1 and x/crypto to v0.56.0 together ([91b70d5](https://gitlab.com/phpboyscout/sigillum/-/commit/91b70d5b983254aeb6b2fdcec463c02d5be68658))

## [v0.4.1](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.4.1)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.4.0...v0.4.1)

### Bug Fixes

- **deps**: update go modules ([bd6905f](https://gitlab.com/phpboyscout/sigillum/-/commit/bd6905f3280b4ccb1052647811d5ffbd9dc3de78))
- **deps**: update go modules ([8c3c3d1](https://gitlab.com/phpboyscout/sigillum/-/commit/8c3c3d17542def176a394eff38efcffeb26a4555))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.39.1 ([2ab4ae9](https://gitlab.com/phpboyscout/sigillum/-/commit/2ab4ae9ae08e51a82c0a6b9555bcda29c00a4b63))
- **deps**: update module gitlab.com/phpboyscout/go/signing-cli to v0.6.1 ([0d9a4bd](https://gitlab.com/phpboyscout/sigillum/-/commit/0d9a4bd1a331d80cab945125f25ff7a7a4a995eb))

## [v0.4.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.4.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.3.0...v0.4.0)

### Features

- **deps**: bump the signing stack to enable named backend instances ([1d9c415](https://gitlab.com/phpboyscout/sigillum/-/commit/1d9c415f0977a41c5b7dc80bb842485890cb5712))

### Bug Fixes

- **deps**: update go modules ([1e642b9](https://gitlab.com/phpboyscout/sigillum/-/commit/1e642b90a6f7be983bdce8c674a4d1b916fdc80b))
- **deps**: update module gitlab.com/phpboyscout/go/errorhandling to v0.4.0 ([630d732](https://gitlab.com/phpboyscout/sigillum/-/commit/630d732ee9edd3effd5f62ee7708103787b5e06f))

## [v0.3.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.3.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.2.2...v0.3.0)

### Features

- **certificate**: offer byte-reproducible output with --signed-at and --reproducible ([a7b2adf](https://gitlab.com/phpboyscout/sigillum/-/commit/a7b2adf3312fa0aac1eb6085240df8d9d27b9887))
- **openpgp**: propagate certificate findings, and report them before erroring ([d9bdd6c](https://gitlab.com/phpboyscout/sigillum/-/commit/d9bdd6c474118c37968cc307bedf97babb011b7f))
- **sigillum**: ship the local encryption backend, and decrypt a report end to end ([57dbac7](https://gitlab.com/phpboyscout/sigillum/-/commit/57dbac77e643e29f5040d78f50458aeb9a0b8d4f))
- **decrypt**: warn the operator about what the certificate parser could not decide ([31afa42](https://gitlab.com/phpboyscout/sigillum/-/commit/31afa42d61a64a0b5726c6aa32f57dd0e837a956))
- **opfile**: make following a symbolic link the caller's decision ([d24487c](https://gitlab.com/phpboyscout/sigillum/-/commit/d24487c2489092242aff2c5b73ce2c4fc93b7c5a))
- **opfile**: replace an output file only once the work has succeeded ([c22c00f](https://gitlab.com/phpboyscout/sigillum/-/commit/c22c00fae7d712d1cc23582353e361d072ceca67))
- read encrypted vulnerability reports, and publish the certificate ([ed5f74b](https://gitlab.com/phpboyscout/sigillum/-/commit/ed5f74baf629a4d388cbed00b415998de3a916a5))
- **ci**: announce releases to Discord ([842ee4e](https://gitlab.com/phpboyscout/sigillum/-/commit/842ee4ec8d16c17047dd1efab23c7bc803b53bc8))

### Bug Fixes

- **decrypt**: decrypt through a withdrawn certificate with a loud warning ([5504a03](https://gitlab.com/phpboyscout/sigillum/-/commit/5504a03ff499a82a97174ca3982b96a7a747b286))
- **openpgp**: read a streaming message for another key as not addressed ([6642b89](https://gitlab.com/phpboyscout/sigillum/-/commit/6642b890a78b983d356c05fb267c26fe70187f86))
- **openpgp**: try every unwrapped session key against the body ([5b10ab0](https://gitlab.com/phpboyscout/sigillum/-/commit/5b10ab061d32bc2c5f08bc23cdb5424858ca29e7))
- **opfile**: report a post-rename flush failure as durability-unconfirmed ([78166a4](https://gitlab.com/phpboyscout/sigillum/-/commit/78166a49a2d3cf102fac99c3f1723863e95d878b))
- **openpgp**: do not bound the outer decrypt walk ([3cfaaab](https://gitlab.com/phpboyscout/sigillum/-/commit/3cfaaab366483a35285522ae16470c830bf85b21))
- **opdest**: refuse a followed symlink output that resolves to an input ([82d3309](https://gitlab.com/phpboyscout/sigillum/-/commit/82d3309086d62f468e8fc466689cf8cdc6cb95fd))
- **opfile**: flush the containing directory so a commit is durable ([5f9ebc9](https://gitlab.com/phpboyscout/sigillum/-/commit/5f9ebc92abb8b02a6bce84c68cd0cb891da957c7))
- close the two guard defects the round-8 fixes left in their siblings ([c5b8d61](https://gitlab.com/phpboyscout/sigillum/-/commit/c5b8d61e1d69ab9f1b49099a897e222837a29c0d))
- **openpgp**: stop three guards taking the rest of the walk down with them ([c36c282](https://gitlab.com/phpboyscout/sigillum/-/commit/c36c2826de11212f087b66142933aa764162318f))
- **certificate**: keep the fingerprint explanation when --created is missing ([3a0e942](https://gitlab.com/phpboyscout/sigillum/-/commit/3a0e9425f40cf2b9960058b7b9b77f50c5285960))
- **cmd**: stop certificate overwriting the private key it was given ([70e08d0](https://gitlab.com/phpboyscout/sigillum/-/commit/70e08d0d4d483c764b760b178ea65018db603e0e))
- **decrypt**: refuse writing over an input, and wire the key service once ([deb5240](https://gitlab.com/phpboyscout/sigillum/-/commit/deb52407f76ac59a048af49e1db70dcabb876229))
- **cmd**: surface the file mode the filesystem would not set ([7811dd9](https://gitlab.com/phpboyscout/sigillum/-/commit/7811dd926a0ad4a84ab3fb0ce2e7be3774c13ba1))
- **openpgp**: stream the candidate walk instead of collecting it ([821f50f](https://gitlab.com/phpboyscout/sigillum/-/commit/821f50f287a82396e0f1104ed857b271ec029731))
- **decrypt**: stop saying the same thing twice, in errors and in comments ([03d3d1e](https://gitlab.com/phpboyscout/sigillum/-/commit/03d3d1eb16a1546439d7c6f8fb80fbe562a7c04e))
- **openpgp**: make the dedup key injective and bound what the walk retains ([6144d6e](https://gitlab.com/phpboyscout/sigillum/-/commit/6144d6eabb22e307fb27aba08cae8880f14b6160))
- **opfile**: set the staged mode through the handle, and survive a filesystem ([6f8282b](https://gitlab.com/phpboyscout/sigillum/-/commit/6f8282bc558ec6ebf300e940f0a8cbaadd6d52a1))
- **openpgp**: bill one derivation per point even when the key service refuses ([7cd0a11](https://gitlab.com/phpboyscout/sigillum/-/commit/7cd0a1132d3dcabb0dc738c99f07ce8ebc6529e8))
- **openpgp**: skip candidates the ceiling refuses, do not abandon the run ([451c606](https://gitlab.com/phpboyscout/sigillum/-/commit/451c606e3d5e05c88c30c1b079e30577c02c422b))
- **test**: frame packets with a length bound that compiles on 32-bit ([0a56623](https://gitlab.com/phpboyscout/sigillum/-/commit/0a56623679f0e7c7d55dc128409a5b47a0258bea))
- **openpgp**: decide packets-or-armour by walking, not by one header ([1c237e0](https://gitlab.com/phpboyscout/sigillum/-/commit/1c237e0e5af1d52ef3d23d1adabd034a5181a739))
- **decrypt**: refuse more than one message instead of silently ignoring the rest ([9a3d68e](https://gitlab.com/phpboyscout/sigillum/-/commit/9a3d68ef150f5f87dd1e9ece1036c720411a668f))
- **openpgp**: bound what is retained to name a message's recipients, not just ([e29741a](https://gitlab.com/phpboyscout/sigillum/-/commit/e29741a21d07b1697f16046bec96114c83fe9801))
- **opfile**: resolve link chains within budget, and clean up exactly once ([b5dd163](https://gitlab.com/phpboyscout/sigillum/-/commit/b5dd163035c3757e9b9bc5db16eb96af56a0b77b))
- **cmd**: report where the output actually landed, from one shared destination ([56a8289](https://gitlab.com/phpboyscout/sigillum/-/commit/56a8289f9be4ca9a2396381b92f4049054f1d447))
- **opfile**: set the staged file's mode instead of letting the umask decide ([db78abf](https://gitlab.com/phpboyscout/sigillum/-/commit/db78abf9646604b50567f7173b8c59c02774c963))
- **openpgp**: bound distinct key-service derivations per message ([f9630f1](https://gitlab.com/phpboyscout/sigillum/-/commit/f9630f13793d9667a2ffd84c383738989a8bb36b))
- **openpgp**: bill one derivation per ephemeral point, not per packet ([ad19667](https://gitlab.com/phpboyscout/sigillum/-/commit/ad196674f3b21cfaa82ad30576a735bb94045434))
- **openpgp**: bound guesses, not packets an attacker can forge ([8ca1905](https://gitlab.com/phpboyscout/sigillum/-/commit/8ca19055a3968921257ad764cc43396621ed4309))
- **openpgp**: end the session-key scan at the encrypted data, and diagnose honestly ([fa8a67c](https://gitlab.com/phpboyscout/sigillum/-/commit/fa8a67ce935166bb1359becec41b0f1e19b61298))
- **openpgp**: stop the cap being the attack, and keep what it learned ([9d6ac16](https://gitlab.com/phpboyscout/sigillum/-/commit/9d6ac16e994054a56bfff08232d55c6951db8ef2))
- **certificate**: name every missing flag, in a fixed order ([a525676](https://gitlab.com/phpboyscout/sigillum/-/commit/a5256764cc8cfffb267296fde4b5cd442cc7dbe6))
- **openpgp**: decide armour by asking what the input is, and bound packet breadth ([676b777](https://gitlab.com/phpboyscout/sigillum/-/commit/676b777daaaa6b8925c5279808a69750111baa4c))
- **openpgp**: try every candidate, and report why when none opens ([25a7c0d](https://gitlab.com/phpboyscout/sigillum/-/commit/25a7c0d6bdb7bb254ce86712ab017cbed3d02b19))
- **decrypt**: clean up the temporary file, and refuse the stdin pair ([e6ac07f](https://gitlab.com/phpboyscout/sigillum/-/commit/e6ac07fdbcabb4fb314c4076e5080b6f340da605))
- **openpgp**: bound compression depth and anchor the armour probe ([db7ffbf](https://gitlab.com/phpboyscout/sigillum/-/commit/db7ffbff25582257563e280e9340391a2160017f))
- **openpgp**: try every candidate session-key packet, within a cap ([b240596](https://gitlab.com/phpboyscout/sigillum/-/commit/b2405965007c87c240f8caf80e29ada8446fba6a))
- **openpgp**: bound message reading and walk every session-key packet ([3d1d55d](https://gitlab.com/phpboyscout/sigillum/-/commit/3d1d55df3fd851e80e8f08f571037233618730cb))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.38.0 ([cfcf2be](https://gitlab.com/phpboyscout/sigillum/-/commit/cfcf2bee142241082aaaf7c1d47c67f793193235))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.37.1 ([64ff98f](https://gitlab.com/phpboyscout/sigillum/-/commit/64ff98fda7cc5e70e4a1cea18c1247f517480309))
- **deps**: take golang.org/x/mod to v0.40.0 for GO-2026-6179/6180 ([61b4853](https://gitlab.com/phpboyscout/sigillum/-/commit/61b48537073830f77bda62472ca46537ffa5ce18))
- **deps**: require go 1.26.6 for the stdlib advisories ([748b68f](https://gitlab.com/phpboyscout/sigillum/-/commit/748b68f95711113f8fcfb2e7094a2bb708266824))
- **ci**: bump the cicd components to v0.36.0 for Go 1.26.6 ([901f648](https://gitlab.com/phpboyscout/sigillum/-/commit/901f6484a4a6188e20734e8e6aba1e20093467f2))
- **deps**: update module gitlab.com/phpboyscout/go-tool-base to v0.37.0 ([4de8c45](https://gitlab.com/phpboyscout/sigillum/-/commit/4de8c4526e6a65628852594b9f960bbc78cd7163))
- add the MIT licence file ([31d0788](https://gitlab.com/phpboyscout/sigillum/-/commit/31d07888c7113307e9bd6d8370ce5813017d1361))
- **deps**: update go modules ([34b08fa](https://gitlab.com/phpboyscout/sigillum/-/commit/34b08fafd8c07e0ff8c93bb169137cc9d9ca2b01))
- **build**: point the golangci-lint tool directive at v2 ([0a9e916](https://gitlab.com/phpboyscout/sigillum/-/commit/0a9e9160713dad6475aa14fa333729d9c8eb6270))

## [v0.2.2](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.2.2)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.2.1...v0.2.2)

### Bug Fixes

- **deps**: pin signing-aws-kms v0.3.0 for the Ed25519 KMS branch ([06dbd37](https://gitlab.com/phpboyscout/sigillum/-/commit/06dbd3772518ae4c2310025b9fbf842dbde1ee50))
- **cli**: align the attach manifest with the pinned signing-cli ([6aed19a](https://gitlab.com/phpboyscout/sigillum/-/commit/6aed19afe23ce248ac28fbd55f13a3e063987185))
- **deps**: update go dependencies ([6dfd534](https://gitlab.com/phpboyscout/sigillum/-/commit/6dfd534e8432860dfd0b71fc69a7685706cee8c8))
- **deps**: update go dependencies ([0233979](https://gitlab.com/phpboyscout/sigillum/-/commit/0233979e786a2fa98487f6c1a203e8d42db048ef))

## [v0.2.1](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.2.1)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.2.0...v0.2.1)

### Bug Fixes

- **release**: make sigillum stateless — disable the init feature ([3680176](https://gitlab.com/phpboyscout/sigillum/-/commit/36801762378fb956f989511aee525d009348c5d7))
- **release**: skip the config gate for the sign/keys commands ([5990a2d](https://gitlab.com/phpboyscout/sigillum/-/commit/5990a2d5129990a57d922f8d24a6850b0a2e6acf))

## [v0.2.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.2.0)

[Compare to previous version](https://gitlab.com/phpboyscout/sigillum/-/compare/v0.1.0...v0.2.0)

### Features

- **release**: enable signing, macOS notarization, and self-update verification ([119ab1d](https://gitlab.com/phpboyscout/sigillum/-/commit/119ab1d4b15a540f056b5c459c802fe1e74ffdcf))

### Bug Fixes

- **deps**: update module gitlab.com/phpboyscout/go/signing-aws-kms to v0.2.5 ([1f895f8](https://gitlab.com/phpboyscout/sigillum/-/commit/1f895f81c711bd172cdbb65732a521a4e9d726df))

## [v0.1.0](https://gitlab.com/phpboyscout/sigillum/-/releases/v0.1.0)

### Features

- attach the sign/keys command tree from go/signing-cli ([817d654](https://gitlab.com/phpboyscout/sigillum/-/commit/817d6549a83f5b508c834ef65418aa58da5b63b5))
