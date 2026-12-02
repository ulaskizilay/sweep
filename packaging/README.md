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

## What a `V*` tag publishes

`.github/workflows/release.yml` runs on a `V*` tag and publishes one archive plus
its checksum:

```
sweep-<version>-x86_64-linux.tar.gz    bin/sweep, LICENSE, README.md,
                                       man pages, bash/zsh/fish completions
SHA256SUMS
```

The archive is x86_64 only, because that is the architecture the job builds and
the one the maintainer can run. `aarch64` is supported by the `PKGBUILD` because
Arch builds from source there; there is no prebuilt aarch64 binary to claim.

The job refuses a tag whose name disagrees with the version the binary prints,
and it runs the test suite before packaging: a tag can point at a commit whose CI
run is still going, or whose CI was cancelled by a later push.

**Two releases have published.** `V0.1.1` on 15 November 2026 at `d6e6175`, and
`V0.1.2` on 17 November 2026 at `91c25dc`. Both archives were fetched without
credentials, matched `SHA256SUMS`, held 32 entries (binary, `LICENSE`,
`README.md`, fifteen man pages, three completions) and printed their own
version. `V0.1.2`'s archive is `sweep-0.1.2-x86_64-linux.tar.gz`, sha256
`8e5bcb2499f497a5fac3618dfdfc6703bedf71fee8a57cef4a0162b383ea10fb`.

The earlier `V0.1.0` tag published nothing: it reached the test gate and stopped,
because a property test symlinked into `/usr/lib/firmware` and answered
`not_found` on a runner without `linux-firmware`. That was a defect in the test,
not in the runner - it proved the host rather than the guard.

Before that, the packaging half was rehearsed by hand on 14 November 2026 at
`98e55b3`: `cargo test --workspace --all-targets` and
`cargo build --release --locked` passed, the version check read `0.1.0` from the
binary, and the assembled tree held the same contents. If the job fails, the
same steps run by hand:

```bash
cargo build --release --locked
cargo test --workspace --all-targets
./target/release/sweep --version          # must match the tag
# assemble the same tree, then:
tar -C dist -czf sweep-<version>-x86_64-linux.tar.gz sweep-<version>-x86_64-linux
sha256sum ./*.tar.gz > SHA256SUMS
```

## Signed pacman repository

The released `sweep-cli` package is also published to a pacman repository on
GitHub Pages, so `pacman -S sweep-cli` works while AUR registration is closed
(`docs/adr/0007-imzali-pacman-deposu-github-pages.md`):

```ini
[sweep]
SigLevel = Required DatabaseOptional
Server = https://ulaskizilay.github.io/sweep/repo/$arch
```

`.github/workflows/repo.yml` runs on a `V*` tag, builds the tag's PKGBUILD in an
`archlinux:latest` container, signs the package and the database, appends them
to the `repo` branch, and deploys Pages. The branch is appended to rather than
rebuilt, so an older version stays downloadable for a downgrade. Packages are
about 1.5 MB each; Pages allows 1 GB per site.

The repository currently holds `x86_64` only, because that is the architecture
the job builds. `aarch64` is still served by the PKGBUILD.

### The signing key

The key is dedicated to package signing and is not the key that signs commits.
Create it once, keep the private half out of the repository, and store the
revocation certificate offline:

```bash
export GNUPGHOME="$(mktemp -d)"
gpg --quick-generate-key "sweep package repository <ulaskizilay@users.noreply.github.com>" ed25519 sign 2y
fpr="$(gpg --with-colons --list-keys | awk -F: '/^fpr:/{print $10; exit}')"
gpg --armor --export "$fpr" > sweep.gpg
gpg --armor --export-secret-keys "$fpr" > sweep-secret.asc
gpg --output revoke.asc --gen-revoke "$fpr"
```

Then put the private half and its passphrase in the repository's secrets and
delete the local export:

```bash
gh secret set REPO_GPG_PRIVATE_KEY < sweep-secret.asc
gh secret set REPO_GPG_PASSPHRASE     # prompts for the passphrase
shred -u sweep-secret.asc
```

The workflow signs with `gpg --detach-sign --pinentry-mode loopback
--passphrase-file`, not with `makepkg --sign` or `repo-add --sign`: those two
ask gpg-agent for the passphrase, and the agent has no tty on a runner.

Rotating the key means generating a new one, replacing both secrets, publishing
the new `sweep.gpg`, and telling users to repeat the two `pacman-key` commands.
Packages already installed are unaffected; the old key can stay in user
keyrings for as long as old packages are downloadable. If the key leaks, revoke
it with `revoke.asc`, publish the new key, and say so in the release notes.

If the workflow fails, the same steps run by hand:

```bash
cd packaging/sweep-cli
makepkg -f
for pkg in sweep-cli-*.pkg.tar.zst; do gpg --detach-sign "$pkg"; done
git clone -b repo https://github.com/ulaskizilay/sweep.git /tmp/sweep-repo
cp sweep-cli-*.pkg.tar.zst* /tmp/sweep-repo/x86_64/
cd /tmp/sweep-repo/x86_64
repo-add sweep.db.tar.gz sweep-cli-*.pkg.tar.zst
gpg --detach-sign --output sweep.db.sig sweep.db.tar.gz
cp --remove-destination sweep.db.tar.gz sweep.db
cp --remove-destination sweep.files.tar.gz sweep.files
gpg --armor --export <fingerprint> > ../sweep.gpg
git add -A && git commit -m "repo: sweep-cli <version>" && git push origin repo
```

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