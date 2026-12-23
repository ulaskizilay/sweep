# Changelog

All notable changes to `sweep` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

`V0.1.0` is tagged but was never published: the release job stopped at its own
test gate, so no archive exists for it. `V0.1.1` is the first published release.

## [Unreleased]

### Added

- Cleanup confirmations show affected sections, the plan hash, and example
  paths. `--expect-plan` lets callers require the hash from a separate dry run.
- `sweep history --log-mib` controls how much of the operation log to read.

### Fixed

- Concurrent runs receive distinct operation-log session IDs.
- A log tail starting at the beginning of a record keeps that record.

## [0.1.5] - 2026-12-22

### Changed

- Verified Rust 1.88 as the minimum compiler for the locked Linux workspace.
- Signed release checksums and added install, upgrade, and removal gates for the
  x86_64 pacman package. The aarch64 PKGBUILD continues to build from source.
- Expanded the field validation protocol and recorded the V0.1.4 physical
  CachyOS/btrfs/x86_64 verification. Physical ext4 and aarch64 evidence remains
  pending.

### Fixed

- Cleanup uses the visible layer of a stacked mount. A hidden read-only
  layer no longer blocks a writable mount at the same path.
- Updated Serde dependencies to address RustSec advisories.
- Fixed the alignment of the README’s trash confirmation preview.
- Trash moves preserve existing entries. A kernel or filesystem without
  `RENAME_NOREPLACE` support refuses the move and leaves the source in place.

## [0.1.4] - 2026-12-06

### Added

- `sweep orphans` to inspect unowned cache directories with size and age, and
  optionally move age-gated or chosen directories to the freedesktop trash via
  `--trash` (`docs/adr/0008-yetim-onbellek-icin-cope-tasima-komutu.md`).
- Read-only Flatpak application directory evidence in `orphan_cache`.
- `fuzz_mountinfo` and `fuzz_privilege_request` fuzz targets plus workspace
  doc-tests.

### Changed

- Extracted inline unit test modules into sibling `tests.rs` files across large
  `sweep-core` and `sweep-cli` modules.
- Updated `sweep status` `orphan.cache` finding to suggest `sweep orphans`.

### Fixed

- Rejected out-of-range octal escapes (`\400`..`\777`) in `fs_facts::unescape`
  to prevent `u8` overflow panics.

## [0.1.3] - 2026-12-03

### Added

- A signed pacman repository at
  `https://ulaskizilay.github.io/sweep/repo/$arch`, so `pacman -S sweep-cli`
  works while AUR registration is closed
  (`docs/adr/0007-imzali-pacman-deposu-github-pages.md`).
- `sweep __manpage --out-dir` to generate all visible command man pages in one
  invocation, removing the duplicated command lists from `release.yml` and both
  `PKGBUILD` files.

### Changed

- Split `crates/sweep-cli/src/pipeline.rs` into focused submodules (`mod.rs`,
  `build.rs`, `execute.rs`, `render.rs`, `tests.rs`).

### Fixed

- Isolated `consent::ask` terminal detection so unit tests pass
  deterministically under pseudo-terminals as well as pipes.

## [0.1.2] - 2026-11-17

### Added

- `installer` reads the downloads directory the user configured instead of
  assuming `~/Downloads`.
- `aur` names the helper command that cleans the part of the cache it leaves
  alone.
- A probe for the two artifact candidates, with thresholds fixed before the
  measurement (`docs/ARTIFACT_CANDIDATES.md`).

### Changed

- The repository is public: release archives and the `sweep-cli` PKGBUILD are
  installable without an authenticated client.
- The orphan-cache deletion is declined, and `docs/ORPHAN_DATA.md` records the
  counterexample that justifies the decision.

### Fixed

- The open-file test states the set it inspects instead of snapshotting `/proc`.

## [0.1.1] - 2026-11-16

The first release the pipeline can publish.

### Added

- `versions` rules keep the newest N entries, the launcher's target, and a
  `keep_days` floor.
- A release job that re-runs the suite against the tagged commit, checks that
  the tag and the binary agree, and publishes the archive with `SHA256SUMS`.

### Changed

- Parent resolution is normalized once per plan instead of once per candidate.
- Trash records are written after both handles are open, so a failed move cannot
  leave a `.trashinfo` naming a file that is still where it was.
- `ratatui` 0.30, which drops the `paste` dependency and the second `crossterm`
  the build carried.
- `~/` lines in the ignore file are anchored to `$HOME` even with one component.

### Fixed

- Six CI jobs that had never passed: the licence policy, the unprivileged
  container, btrfs temporary directories, the fuzz toolchain and its musl
  target, a copy-on-write note, and three tests that asserted the host instead
  of the code.

## [0.1.0] - 2026-11-07

First tagged version. Ten commands: `doctor`, `rules`, `clean`, `purge`,
`installer`, `uninstall`, `analyze`, `status`, `optimize`, `history`, plus `aur`
and `completions`.

Every deletion goes through one validated plan and a single non-recursive
`unlinkat`; `clean`, `purge`, `installer`, and `aur` delete permanently while
`analyze` and `uninstall` leftovers move to the freedesktop trash. Sizes are
`st_blocks`, and a copy-on-write filesystem says so instead of promising space
back.

[Unreleased]: https://github.com/ulaskizilay/sweep/compare/V0.1.5...main
[0.1.5]: https://github.com/ulaskizilay/sweep/compare/V0.1.4...V0.1.5
[0.1.4]: https://github.com/ulaskizilay/sweep/compare/V0.1.3...V0.1.4
[0.1.3]: https://github.com/ulaskizilay/sweep/compare/V0.1.2...V0.1.3
[0.1.2]: https://github.com/ulaskizilay/sweep/compare/V0.1.1...V0.1.2
[0.1.1]: https://github.com/ulaskizilay/sweep/compare/V0.1.0...V0.1.1
[0.1.0]: https://github.com/ulaskizilay/sweep/releases/tag/V0.1.0
