# Field validation

## Automated filesystem checks

CI builds the locked workspace with Rust 1.88.0 and tests it on stable.
The filesystem jobs log the compiler, kernel, and fixture mount. The full
suite runs on btrfs. The CLI suite also runs on loop-mounted ext4 and on a
writable tmpfs mounted over a read-only tmpfs at the same path.

In a sandbox with stacked `/tmp` mounts, the same aged partial download was
refused as `read_only_mount` on tmpfs and planned successfully on btrfs. The
mount table had selected the hidden read-only layer because both mount points
had equal prefix length. The parser now uses mount parent IDs to discard
covered layers and their hidden descendants. Regression tests exercise both
layer orders and verify that a visible read-only layer still refuses cleanup.
After the change, the same dry run plans one item with zero refusals on both
filesystems.

Local verification used Rust 1.99.1, Linux 7.3.6-3-cachyos, and UID 1000.
All 653 workspace tests passed on both tmpfs and btrfs. All 97 CLI tests
passed on ext4 in a QEMU guest with the same kernel and UID. The locked Linux
workspace also built with Rust 1.88.0.

These are automated checks. The field coverage table below records released
builds run on actual user machines.

CI proves the code against synthetic fixtures on two architectures. It cannot
prove that the decisions survive contact with a real Arch machine: a mount table
with a btrfs subvolume in an unexpected place, a package set that owns half of
`/var/cache`, a home directory whose `~/.cache` is a symlink. Those are the
cases where a cleanup tool earns or loses trust, and only a real machine can
produce them.

This document is the protocol for collecting that evidence. It is deliberately
read-only: a field report never deletes anything.

## What counts as a field report

A report is useful when it contains:

- a released build (`sweep --version` names a tag, not a local `cargo run`),
- `sweep doctor --json` from the machine,
- `sweep rules verify` with its exit code,
- `sweep clean --dry-run --json`, and
- the filesystem and architecture the roots live on.

A report that says "it worked" without those files cannot be checked and is not
counted as coverage.

## Protocol

1. Install a released build: the release archive, or `packaging/sweep-cli` via
   `makepkg -si`. Do not test a `cargo run` build; the version check matters.
2. Run the collector:

   ```console
   $ scripts/field_report.sh
   ```

   It writes a directory named `field-report-<timestamp>/` with one file per
   command under `raw/` (`<command>.txt`, `<command>.err` when non-empty, and
   `<command>.exit`), plus a `report.md` summary. Nothing is deleted, moved, or
   elevated.
3. Read the output before sharing it. Absolute paths can contain a username, a
   project name, or a file name you would rather not publish. Redact them; the
   report is still useful with `$HOME` replaced by `/home/u`.
4. Open a "Field report" issue and attach the directory (or a tarball of it).
5. Optional, and only for a section you can afford to lose: run
   `sweep clean --only <section> --yes`, then `sweep history --json --limit 1`
   and include the result. This is the only step that changes the machine, and
   it is not required for the coverage table.

## Coverage

The table tracks distinct machines, not reports. One machine reporting ten times
is one row.

| Filesystem | x86_64 | aarch64 |
|---|---|---|
| ext4 | - | - |
| btrfs | [#10](https://github.com/ulaskizilay/sweep/issues/10) (CachyOS) | - |
| xfs | - | - |
| other | - | - |

The first report is from CachyOS, an Arch-based distribution: the table records
the filesystem and architecture, and the linked report names the distribution
and kernel so the evidence stays checkable.

A row is filled when a report includes a dry run whose roots live on that
filesystem. `tmpfs` and `overlay` do not count: they are the CI environment.

## What a report is checked against

- `doctor` must name every mount the tested roots live on, and must not claim a
  copy-on-write filesystem is anything else.
- `rules verify` must exit 0. A parse error in a built-in pack is a release
  blocker, not a field finding.
- The dry run's skip reasons must be explicable from the machine: "tool not
  installed", "path not present", "newer than N days". A refusal that cannot be
  explained from the report is a bug.
- A root that exists, is writable, and is still skipped without a reason is the
  most valuable finding a report can contain.

## Residual risks to watch

These are stated in `docs/SAFETY.md`; a field report is the only way to learn
whether they matter in practice.

- **R1** - the leaf can be swapped between the check and the `unlink`.
- **R3** - snapshot detection is name-based.
- **R7** - a paused download looks abandoned.
- **R12** - a launcher can move between the last read and the unlink.

If a report shows one of these happening, stop the rollout and open an issue
with the report attached rather than a summary of it.
