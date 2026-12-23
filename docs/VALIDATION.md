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

## Protocol

1. Use the same released version across the matrix. The current baseline is
   V0.1.4. On x86_64, verify the signed pacman package or the release archive
   against its published checksum. On aarch64, use the stable PKGBUILD and
   verified tag source. Record the source, verification method, package or
   archive digest, and the binary version. See [packaging](../packaging/README.md).
2. On the physical machine, run as an ordinary user:

   ```console
   $ FIELD_RELEASE=V0.1.4 SWEEP=/path/to/sweep scripts/field_report.sh
   ```

   The collector writes a new private `field-report-<timestamp>/` directory.
   It records the kernel, architecture, mount and filesystem information,
   version, binary digest, command exit codes, and JSON preview. The collector
   performs neither cleanup nor elevation. A report with a version mismatch
   or a failed required command is a diagnostic report.
3. Compare the preview with what should be selected on the machine. Check
   the mount covering each tested root in `doctor`, the rules verification
   result, and the rule and final refusal codes in the dry-run JSON. Record
   expected omissions such as a missing tool or a recent file. Investigate any
   unexplained refusal, eligible item missing from the plan, or unanticipated
   planned item.
4. To verify changes to files, use a fresh disposable home directory on the
   tested filesystem. Set `HOME` to it and clear inherited `XDG_CONFIG_HOME`,
   `XDG_CACHE_HOME`, `XDG_DATA_HOME`, and `XDG_STATE_HOME`. Create an older
   partial download, a fresh partial download, an older ignored partial
   download and an unrelated control file. Preview
   `sweep clean --dry-run --only user-essentials --json`. Confirm the old
   candidate is the only planned item, then run
   `sweep clean --only user-essentials --yes --json` inside the disposable home.
   Check that the other files still have their original contents.
5. In the same isolated home, create an old orphan cache with a known payload.
   Verify the candidate in `sweep orphans --trash --dry-run --json` before
   applying `sweep orphans --trash --yes --json`. Restore it through the
   freedesktop trash implementation available on that machine. Check the
   original path and byte digest and confirm both the trash payload and restore
   record were cleared. Record the restore implementation and any skipped check.
6. Keep `raw/` private. Share only reviewed copies or a path-free summary.
   Replace home and project paths, machine names, device identifiers and mount
   sources consistently. Keep filesystem types, rule IDs, reason codes and
   counts intact. Link the reviewed evidence from the coverage table. File an
   issue for unexpected behavior with the release, environment, affected
   scenario and expected result.

## Coverage

The table records independent physical machines for the baseline. A refreshed
report from the same machine updates its row. CI, containers, emulation and
loop-mounted fixtures provide additional automated evidence.

| Physical target | V0.1.4 report | Coverage |
|---|---|---|
| CachyOS / btrfs / x86_64 | [Physical V0.1.4 report](field-reports/v0.1.4-cachyos-btrfs-x86_64.md) | Preview, permanent removal and KDE restore passed. Historical [V0.1.2 report](https://github.com/ulaskizilay/sweep/issues/10). |
| Arch Linux / ext4 / x86_64 | [Physical V0.1.4 report](field-reports/v0.1.4-cachyos-ext4-x86_64.md) | Preview, permanent removal and KDE restore passed on physical ext4 (CachyOS, Arch-based, external USB disk). |
| Linux / aarch64 | Pending | Required. Record the backing filesystem and distribution. |

ext4 and btrfs are the baseline storage targets. Add XFS or other filesystems
when support is explicitly included in the field baseline or a report identifies
filesystem-specific behavior that needs verification.

## Release follow-up

A baseline is complete when each required physical machine has a linked report
for the same release and no open finding can cause data loss. Record the prior
run and the new release when retesting. Repeat affected scenarios after changes
to mount detection, deletion and trash policy, or package contents. Reproduce a
potential data-loss finding with disposable fixtures and resolve it before
continuing rollout.

## Residual risks to watch

These are stated in `docs/SAFETY.md`; a field report is the only way to learn
whether they matter in practice.

- **R1** - the leaf can be swapped between the check and the `unlink`.
- **R3** - snapshot detection is name-based.
- **R7** - a paused download looks abandoned.
- **R12** - a launcher can move between the last read and the unlink.

If a report shows one of these happening, stop the rollout and open an issue
with the report attached rather than a summary of it.
