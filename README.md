<div align="center">

# sweep

**Previewable disk cleanup and system health for Arch Linux.**

[![CI](https://github.com/ulaskizilay/sweep/actions/workflows/ci.yml/badge.svg)](https://github.com/ulaskizilay/sweep/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](rust-toolchain.toml)
[![Arch Linux](https://img.shields.io/badge/platform-Arch%20Linux-1793d1.svg)](#requirements)

<br>

<img src="site/assets/doctor.svg" alt="sweep doctor reporting mounts, copy-on-write status and snapshot directories" width="780">

<sub><code>sweep doctor</code>: inspects mounts, copy-on-write filesystems, snapshot trees, and kernel capabilities before anything runs.</sub>

</div>

---

## Overview

`sweep` reclaims cache, log, build artifact, and package space on Arch Linux. Start with `sweep clean --dry-run` to review candidates before permanent removal. The cleanup checks include protected paths, recognized snapshot directories, and files visible to the open-file scan. The [safety model](docs/SAFETY.md#residual-risks) describes the limits of those checks.

- **One deletion funnel**: Planned permanent deletions go through the path policy and a non-recursive `unlinkat` syscall.
- **Fail-closed by design**: Missing mount info, unreadable `/proc` entries, or active file handles always result in a refusal with a stable reason code.
- **Never runs as root**: `sweep` refuses `uid 0` (exit 78). System caches elevate only after user confirmation via `run0` or `sudo` with a fixed, shell-free argument list.
- **Recoverable trash moves**: `analyze`, `orphans --trash`, and the leftover phase of `uninstall` move eligible items to the freedesktop trash.
- **Operation history**: Deletions, trash moves, and index rebuilds can be reviewed in `~/.local/state/sweep/operations.jsonl`.

---

## Architecture & Safety Pipeline

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/assets/pipeline-dark.svg">
  <img src="site/assets/pipeline-light.svg" alt="Rules become a validated plan, and only then a single deletion syscall" width="900">
</picture>

</div>

```mermaid
flowchart LR
    A[TOML Rules / CLI Target] --> B[Read-Only Scanner]
    B --> C{20-Point Path Policy}
    C -->|Deny| D[Refused with Reason Code]
    C -->|Allow| E[Validated Plan + Hash]
    E --> F{Confirmation Gate}
    F -->|--dry-run / Declined| G[Exit Without Changes]
    F -->|Confirmed| H{Action Type}
    H -->|clean / purge / aur / installer| I[Single Funnel: unlinkat]
    H -->|analyze / orphans --trash / uninstall leftovers| J[Freedesktop Trash: renameat2]
    H -->|uninstall packages| P[pacman -Rs]
    I --> K[operations.jsonl]
    J --> K
    P --> K
```

Four structural invariants hold across the codebase:

1. **`PlanItem` has no public constructor.** `Plan::push` is the only builder, and it invokes `validate` first.
2. **Planned permanent deletions share one function.** `sweep_core::funnel::apply` handles planned file removal. Trash moves use the freedesktop trash, and package removal is delegated to `pacman -Rs`.
3. **Any uncertainty is a refusal.** Unreadable mounts, unknown filesystems, or open file handles in `/proc` deny rather than guess.
4. **Deletion cannot recurse.** `unlinkat` on a non-empty directory fails with `ENOTEMPTY` at the kernel level.

### Privilege Boundary (`--privileged`)

System caches under `/var/cache` and `/var/log` are cleaned without running the main tool as root:

```mermaid
sequenceDiagram
    participant U as User Process (uid != 0)
    participant T as Terminal / User
    participant R as run0 / sudo (fixed argv, no shell)
    participant E as Elevated Child (uid 0)

    U->>U: Scan user & system rules (read-only)
    U->>T: Display plan + plan hash
    T->>U: Confirm user cleanup, then confirm elevation
    U->>R: Spawn same binary with plan on stdin
    R->>E: Exec with fixed argument list
    E->>E: Rebuild catalog roots, re-derive selection, re-run 20-point validation
    E->>E: Apply deletions via single funnel
    E-->>U: Emit JSON lines (root never writes to $HOME)
    U->>U: Append rows to ~/.local/state/sweep/operations.jsonl
```

---

## Terminal Previews

### System Health Snapshot (`sweep status`)

Read-only summary of disk usage, memory, package cache, orphan packages, unowned cache directories, trash, user systemd units, and the last sweep, with actionable next commands.

<div align="center">
<img src="site/assets/status.svg" alt="sweep status showing host health, disk usage, package cache, orphan cache, and actionable recommendations" width="780">
</div>

### Previewing a Cleanup Plan (`sweep clean --dry-run`)

Shows every section, item count, refused paths with reasons, and the deterministic plan hash before touching a single byte.

The interactive confirmation shows the sections with candidates, the plan hash,
and up to five example paths. To require a match with a separate preview, copy
its plan hash into `--expect-plan` and keep the same command and section filters:

```bash
sweep clean --dry-run --only browsers
sweep clean --only browsers --expect-plan HASH_FROM_PREVIEW --yes
```

`clean`, `purge`, `aur`, and `installer` accept `--expect-plan`. A mismatch
exits with status 6 before deletion. The hash covers the planned rules and
resolved paths. The filesystem checks run separately during application.

<div align="center">
<img src="site/assets/clean-dry-run.svg" alt="sweep clean --dry-run previewing a validated cleanup plan with plan hash and skip reasons" width="780">
</div>

### Interactive Disk Explorer (`sweep analyze`)

Full-screen TUI to inspect directory sizes, sort by size/name/age, filter entries, and move chosen items to the freedesktop trash with a confirmation dialog.

<div align="center">
<img src="site/assets/analyze.svg" alt="sweep analyze listing cache directories by size, largest first" width="780">
<br><br>
<img src="site/assets/analyze-confirm.svg" alt="sweep analyze asking for confirmation before moving a cache directory to the trash" width="780">
</div>

---

## Command Suite

```mermaid
flowchart TB
    S[sweep] --> M[Maintenance & Cleanup]
    S --> X[Exploration & Removal]
    S --> I[Diagnostics & Audit]

    M --> M1[clean: rule-based cache & log sweep]
    M --> M2[purge: manifest-gated build artifacts]
    M --> M3[aur: built .pkg.tar.* archives]
    M --> M4[installer: stale downloads & ISOs]
    M --> M5[optimize: user-side index rebuilds]

    X --> X1[analyze: TUI explorer & --largest]
    X --> X2[uninstall: pacman -Rs + trash leftovers]
    X --> X3[orphans: list & trash unowned caches]

    I --> I1[status: read-only health summary]
    I --> I2[doctor: mounts, CoW, capabilities]
    I --> I3[rules: list & verify TOML catalog]
    I --> I4[history: operation log by session]
```

| Command | Purpose |
|---|---|
| `sweep status` | Read-only health summary: disk, inodes, memory, package cache, orphans, trash, user units, last sweep (`--json` supported) |
| `sweep doctor` | Diagnostic report of mounts, btrfs CoW/snapshots, base directories, and kernel capabilities (`--json` supported) |
| `sweep rules list \| verify` | Inspect the 136-rule catalog across 16 sections and validate user overlays |
| `sweep clean` | Reclaim cache, log, and trash space; `--dry-run` previews, `--only <section>` targets one section, `--privileged` includes system caches |
| `sweep purge` | Remove project build artifacts (`node_modules`, `target`, `.venv`, etc.) only when paired with their manifest |
| `sweep aur` | Remove built `.pkg.tar.*` archives in `paru`, `yay`, and `trizen` caches while preserving PKGBUILDs and sources |
| `sweep installer` | Remove downloaded `.pkg.tar.zst`, `.deb`, `.iso`, and `.AppImage` installers from `XDG_DOWNLOAD_DIR` |
| `sweep analyze` | Interactive TUI disk explorer that moves selected entries to trash; `--largest N` lists top files for scripts |
| `sweep uninstall [pkg]` | Package inventory, or `pacman -Rs` transaction preview and removal with exact-name leftover trashing |
| `sweep orphans` | Inspect unowned cache directories and optionally move age-gated entries to the freedesktop trash (`--trash`, `--min-age`, `--dry-run`, `--json`) |
| `sweep optimize` | Rebuild user-side fontconfig, application, and MIME indexes via their owning tools |
| `sweep history` | Read back `~/.local/state/sweep/operations.jsonl` grouped by session (`--verbose`, `--json`) |
| `sweep completions <shell>` | Print shell completions for `bash`, `zsh`, or `fish` |

`sweep history` shows up to 20 runs from the latest 8 MiB of the operation log
by default. Use `--limit` to change how many runs are displayed and `--log-mib`
to read up to 64 MiB. Sweep appends to the JSONL file without automatic expiry.
To archive the log, move it while no Sweep commands are writing to it. The
next mutating run that logs operations creates a new file.

---

## What It Protects

Every refusal returns a stable reason code rather than a silent skip:

| Protected Target | Enforcement |
|---|---|
| `/usr`, `/bin`, `/lib`, `/etc`, `/boot`, `/opt`, `/var/lib`, ... | Compile-time protected root list; no rule or config can narrow it |
| `~/.ssh`, `~/.gnupg`, `~/.password-store`, keyrings | Identity and credential stores are never treated as caches |
| `~/.cache`, `~/.config`, `~/.local/share`, `~/.local/state` | Base directories themselves are protected from whole-tree removal |
| Read-only & unknown mounts | Unknown or truncated mount tables deny all operations on affected paths |
| `/.snapshots`, `@snapshots`, `/timeshift` | Recognized snapshot paths are excluded. Detection uses directory names. |
| Mount points | Unmounting via directory removal is refused |
| Foreign-owned, sticky-parent, and immutable files | Kernel ownership and flags are respected |
| Open files (`/proc` inode scan) | Files visible to the open-file scan and detected database sidecars are refused |

Symlinked ancestors (such as `~/.cache -> /mnt/ssd/cache`) are resolved to their physical path, re-checked against the full deny list, and opened with `RESOLVE_NO_SYMLINKS`. See [`docs/SAFETY.md`](docs/SAFETY.md) for the complete safety contract.

---

## Rules & Configuration

### Rule Catalog & User Overlays

The built-in catalog ships as TOML packs (`rules/01-system.toml` through `rules/16-model-caches.toml`, 136 rules across 16 sections). Add custom rules in `~/.config/sweep/rules.d/*.toml` and verify them with:

```bash
sweep rules verify
sweep rules list --verbose
```

See [`docs/RULES.md`](docs/RULES.md) for the full rule schema and retention kinds (`dir-sweep`, `dir-age`, `file-pattern`, `pkg-cache`, `hf-cache`, `versions`, `project-artifacts`, `report-only`, and more).

### User Ignore File

Protect specific paths or patterns permanently in `~/.config/sweep/ignore`:

```text
# Keep manual vendor checkouts
~/code/vendor-checkout

# Keep disk images anywhere
*.iso
```

### Key Safeguards by Workflow

- **Project artifacts (`sweep purge`)**: Only removes build directories sitting beside a matching manifest (`Cargo.toml` + `target`, `package.json` + `node_modules`). Stray directories without a manifest are skipped and reported.
- **AUR caches (`sweep aur`)**: Deletes only compiled `.pkg.tar.*` archives; clones, `PKGBUILD` recipes, and upstream sources are preserved.
- **Model weights (`--only model-caches`)**: Opt-in only. Uses `hf-cache` to remove unreferenced Hugging Face `blobs/` and `*.incomplete` files without breaking `snapshots/`.
- **Package cache (`pkg-cache`)**: Matches `paccache -k2` semantics using pacman's `vercmp` and keeps recently downloaded packages (`keep_days`) to preserve active downgrades.

---

## Requirements

- **OS**: Arch Linux, or Linux with `/proc/self/mountinfo`
- **Kernel**: Linux 5.6+ recommended for `openat2` (older kernels use a component-walk fallback with identical verdicts)
- **Build**: Rust 1.88+ for a locked Linux build. CI builds with 1.88.0 and runs the full test suite on stable.

---

## Install

### Arch Linux (signed repository)

`pacman` can install and upgrade `sweep-cli` from a repository whose database and
packages are signed. Import the key once and mark it trusted locally; that local
signature is what replaces the Arch master keys for a third-party repository:

```bash
curl -fsSL https://ulaskizilay.github.io/sweep/repo/sweep.gpg -o sweep.gpg
fingerprint=6CBFA74D2288EFF8F0B6F12B7AB5705ACF42C6B1
test "$(gpg --show-keys --with-colons sweep.gpg | awk -F: '$1 == "pub" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }')" = "$fingerprint" &&
  sudo pacman-key --add sweep.gpg &&
  sudo pacman-key --lsign-key "$fingerprint"
```

Add the repository to `/etc/pacman.conf`:

```ini
[sweep]
SigLevel = Required DatabaseRequired
Server = https://ulaskizilay.github.io/sweep/repo/$arch
```

```bash
sudo pacman -Syu sweep-cli
```

The repository is built from the released tag's PKGBUILD and currently serves
`x86_64`; on `aarch64` use the PKGBUILD below. AUR registration is closed
(December 2026), so this is the Arch channel until it reopens.

### Release Archive (x86_64)

For releases with signed checksums, verify the key against the published fingerprint above before importing it. Releases through V0.1.4 provide SHA-256 checksums.

```bash
gh release download -R ulaskizilay/sweep \
  -p 'sweep-*-x86_64-linux.tar.gz' -p SHA256SUMS -p SHA256SUMS.sig -p sweep.gpg
verify_home="$(mktemp -d)"
fingerprint=6CBFA74D2288EFF8F0B6F12B7AB5705ACF42C6B1
test "$(gpg --show-keys --with-colons sweep.gpg | awk -F: '$1 == "pub" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }')" = "$fingerprint" &&
  gpg --homedir "$verify_home" --batch --import sweep.gpg &&
  gpg --homedir "$verify_home" --batch --verify SHA256SUMS.sig SHA256SUMS &&
  sha256sum -c SHA256SUMS &&
  tar -xzf sweep-*-x86_64-linux.tar.gz &&
  install -m755 sweep-*/bin/sweep ~/.local/bin/
```

For V0.1.4, download its archive and `SHA256SUMS` with
`gh release download V0.1.4 -R ulaskizilay/sweep -p '*.tar.gz' -p SHA256SUMS`.
Run `sha256sum -c SHA256SUMS` before extracting the archive.

### Arch Linux PKGBUILD

Two packages are maintained in [`packaging/`](packaging/README.md): `sweep-cli` (pinned release tag) and `sweep-cli-git` (tracks `main`):

```bash
git clone https://github.com/ulaskizilay/sweep.git
cd sweep/packaging/sweep-cli
makepkg -si
```

### Build from Source

```bash
git clone https://github.com/ulaskizilay/sweep.git
cd sweep
cargo build --release --locked
./target/release/sweep doctor
```

### Completions & Man Pages

```bash
sweep completions bash > /usr/share/bash-completion/completions/sweep
sweep completions zsh  > /usr/share/zsh/site-functions/_sweep
sweep completions fish > /usr/share/fish/vendor_completions.d/sweep.fish

sweep __manpage       > /usr/share/man/man1/sweep.1
sweep __manpage clean > /usr/share/man/man1/sweep-clean.1
```

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/SAFETY.md`](docs/SAFETY.md) | Full safety contract, 20-point path policy, and residual risks |
| [`docs/RULES.md`](docs/RULES.md) | TOML rule schema, retention kinds, and load-time refusals |
| [`docs/ORPHAN_DATA.md`](docs/ORPHAN_DATA.md) | Design notes for orphan cache directory detection |
| [`docs/ARTIFACT_CANDIDATES.md`](docs/ARTIFACT_CANDIDATES.md) | Thresholds and criteria for build artifact detection |
| [`packaging/README.md`](packaging/README.md) | Release packaging and PKGBUILD details |

---

## License

[MIT](LICENSE)
