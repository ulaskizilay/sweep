# Packaging

A PKGBUILD lives here when someone can install it and get the same binary the
repository builds. Both packages exist.

| Directory | Package | Source |
|---|---|---|
| `sweep-cli-git/` | `sweep-cli-git` | `main`, at build time |
| `sweep-cli/` | `sweep-cli` | the `V*` tag's source tarball |

They conflict with each other on purpose: installing both would leave two owners
of `/usr/bin/sweep`, and pacman would have to pick one at the next upgrade.

## `sweep-cli`

Builds the released tag, so a version number names one commit:

```console
$ cd packaging/sweep-cli
$ makepkg -si
```

Built on 17 November 2026 without installing it: `makepkg -f --nodeps` finished
`sweep-cli 0.1.2-1` in 1m20s and produced a 1,527,205-byte
`sweep-cli-0.1.2-1-x86_64.pkg.tar.zst` holding 36 paths - the binary, the
licence, fifteen man pages and three completions. The binary extracted from that
archive prints `sweep 0.1.2` and its `rules verify` accepts the full catalog, and
`.PKGINFO` carries `conflict = sweep-cli-git`. `--nodeps` is only because this
machine installs `cargo` and `rust` through rustup rather than pacman.

`pkgver` tracks the tag the source tarball comes from, and the `sha256sums` is
that tarball's real hash rather than `SKIP`, so the build refuses a source that
is not the tag it names. Bumping either one is a release step: push the tag,
then `updpkgsums`, then `makepkg --printsrcinfo > .SRCINFO`, then commit.

GitHub generates the archive file on request and has regenerated them before, so
a `One or more files did not pass the validity check` after months of not
building this package is not a corrupted download. Re-run `updpkgsums` and treat
the new hash as a deliberate change, with its own commit and a fresh `makepkg`.
The alternative - packaging the release archive
(`sweep-<version>-x86_64-linux.tar.gz`), whose checksum is uploaded once and
cannot drift - ships a prebuilt x86_64 binary, which belongs in a `-bin` package
and would leave `aarch64` with nothing.

## Both packages, and the fakeroot trap

`build()` runs as your normal user; `package()` runs under fakeroot, where
`geteuid()` answers 0. `sweep` refuses to run as root on purpose, so generating
the completions or the man pages from `package()` fails the build with sweep's
own refusal message. That is exactly what happened on 17 November 2026, on the
first real build of these packages: `cargo test` passed, `package()` started, and
`sweep: refusing to run as root` ended the run.

So `build()` generates `gen/` as the user, and `package()` only installs files.
`crates/sweep-cli/tests/packaging.rs` holds that: it walks every
`packaging/*/PKGBUILD` and fails if `package()` calls the binary.

## `sweep-cli-git`

Builds the current `main`. The **package** version is `r<commits>.<short-sha>`,
because a tracking package cannot name a release it is not built from:

```console
$ cd packaging/sweep-cli-git
$ makepkg -si
```

Built on 17 November 2026 with `makepkg -f --nodeps`, which finished
`sweep-cli-git r84.91c25dc-1` and produced a 1,527,224-byte archive with the same
36 paths as `sweep-cli`. The binary reports the crate version the source declares,
which is what `--version` means everywhere else: the package version is the one
that names the commit, and the two differ on purpose. When the commit matters - a
bug report, a rebuild - quote the package version.

`cargo build` and `cargo test` both run with `--locked --offline`, so the
dependency versions are the ones in `Cargo.lock` and a missing crate fails the
build instead of silently changing the graph. `prepare()` fetches those crates
before the build starts.

The static `pkgver` in the PKGBUILD is `r0.g0000000`, and `.SRCINFO` carries the
same string: `makepkg --printsrcinfo` copies the static value rather than running
`pkgver()`, so the two files cannot drift. The build replaces it with the real
`r<commits>.<sha>`; a placeholder that looks like a build goes stale with the
next commit.

Completions and the man pages are **generated from the built binary**, not from
copies kept in this directory:

```sh
sweep completions bash > /usr/share/bash-completion/completions/sweep
sweep completions zsh  > /usr/share/zsh/site-functions/_sweep
sweep completions fish > /usr/share/fish/vendor_completions.d/sweep.fish

sweep __manpage            > /usr/share/man/man1/sweep.1
sweep __manpage rules list > /usr/share/man/man1/sweep-rules-list.1
```

That is the reason `completions` and `__manpage` are commands rather than files
in the repository: an option that exists in `--help` exists in all of them,
because all of them read one `clap` definition. `__manpage` is hidden from
`--help` and from the generated completions, because it is a build helper and not
a thing to type.

The top page names its subcommands `sweep-clean(1)`, `sweep-rules(1)` and so on,
so every one of them needs a page: a reference to a page that is not installed is
a dead end for whoever typed `man sweep-clean`. The `PKGBUILD` therefore lists
each command and a new command needs its own `man_page` line; `__manpage <name>`
refuses a name that is not a command (exit 2) rather than writing an empty file.

## Release checklist

1. Update the workspace version, `packaging/sweep-cli/PKGBUILD` version and
   `.SRCINFO`, and move the user-facing changes from Unreleased into the new
   version section of `CHANGELOG.md`. Generate `.SRCINFO` with
   `makepkg --printsrcinfo`.
2. Tag the prepared commit with `V<version>`. The Release workflow verifies
   the tag and version fields, tests the commit, builds the Linux x86_64
   archive, and runs the extracted binary as an ordinary user. It verifies
   `SHA256SUMS` and signs that file. The release carries the archive,
   `SHA256SUMS`, `SHA256SUMS.sig`, and `sweep.gpg`.
   To rehearse before pushing a tag, dispatch **Release** from the prepared
   ref with the intended version. Manual runs stop after verification and
   release-note preparation.
3. Once the tag exists, refresh the tag tarball checksum with `updpkgsums`,
   regenerate `.SRCINFO`, and commit the recipe. Dispatch **Package repository**
   for that tag from the updated branch with **publish** unchecked to rehearse.
   Dispatch again with **publish** checked after verification. Keep the run
   links with the release notes. The workflow checks Cargo from the tag,
   compares the complete generated `.SRCINFO` against the committed recipe,
   and checks the installed binary version.
4. Confirm the release notes describe the user-visible changes, the supported
   architecture for each channel, and the rollback steps.

The GitHub archive and signed pacman repository serve x86_64. The aarch64
PKGBUILD builds from source. The aarch64 CI cross-build and QEMU check cover
the source architecture.

## Signed pacman repository

GitHub Pages serves the x86_64 database and packages from the `repo` branch.
The repository workflow verifies the candidate database with pacman configured
to require signatures. In a fresh Arch container it installs the staged
package, checks the version and read-only commands, removes it, installs the
previous signed package, upgrades from the staged repository, rechecks the
binary and removes it again. It records checksums of the staged files before
this test and compares them afterward. Only a verified staging tree can be
pushed and deployed.

For rollback, download the desired prior `.pkg.tar.zst` and its matching
`.sig` from the x86_64 repository into the same directory. Verify it with the
trusted release key and install it with
`sudo pacman -U ./sweep-cli-<version>-<pkgrel>-x86_64.pkg.tar.zst`. For a
standalone binary, download an earlier release into a separate directory,
verify its published checksum and signature where available, then replace the
installed executable with the extracted binary. If you temporarily pin a
package while investigating a regression, remove the pin after the fix ships.

### The signing key

The active release key fingerprint is
`6CBFA74D2288EFF8F0B6F12B7AB5705ACF42C6B1`. Its public key is tracked in
[`sweep.gpg`](sweep.gpg). Both workflows verify their detached signatures with a
public-only keyring built from that tracked key. The signing key is dedicated to
releases. Keep the revocation certificate offline and the private key and
passphrase in the `REPO_GPG_PRIVATE_KEY` and `REPO_GPG_PASSPHRASE` repository
secrets. The package builder and clean test container receive no private key.

For planned rotation, publish the new public key and full fingerprint through
the repository and release notes ahead of the switchover. Keep the old public
key in `packaging/previous-sweep.gpg` for the next upgrade rehearsal. Update
`packaging/sweep.gpg`, the README fingerprint and both secrets together. Tell
users to verify and locally trust the new key before the first release signed
with it. Preserve historical public keys and fingerprints for older archive
verification. For a compromised key, publish its revocation, ask users to remove
its trust, and verify the next release against an independently announced
replacement fingerprint before resuming publication.

## Publishing to the AUR

Both `sweep-cli` (pinned tag tarball with verified SHA-256) and `sweep-cli-git`
(`main` git source with `sha256sums = SKIP`) are ready for the AUR: the
repository is public and anonymous fetches succeed.

AUR registration has been closed since 2 December 2026 while automated account
creation is dealt with, and there is no manual queue. Until it reopens the signed
repository above is the Arch channel; nothing in these PKGBUILDs changes when it
does.

Before pushing either package to `ssh://aur@aur.archlinux.org/<pkg>.git`:

1. Register the maintainer SSH public key in your AUR account settings
   (earlier dry-run returned `aur@aur.archlinux.org: Permission denied (publickey)`).
2. Keep `.SRCINFO` in sync with `makepkg --printsrcinfo > .SRCINFO` (never
   hand-edit it).
3. For a new `V*` tag on `sweep-cli`, update `pkgver`, run `updpkgsums`,
   regenerate `.SRCINFO`, and commit before pushing to the AUR remote.
