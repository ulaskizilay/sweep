//! The read-only walker.
//!
//! This module enumerates entries below a rule root. It never deletes, never
//! follows a symbolic link, never crosses a mount boundary, and never returns
//! partial output as if it were complete: a budget that runs out sets
//! [`Stop`], and the caller is expected to say so.
//!
//! Ordering matters. Entries are emitted **post-order** - a directory after its
//! children - because the funnel deletes one entry per `unlinkat` and can never
//! recurse. A directory emitted before its children would fail with `ENOTEMPTY`
//! and be reported as skipped, which is worse than not trying.
//!
//! The walker also refuses to descend into a directory that another rule claims.
//! That is what makes `user.cache.residual` safe: it covers the cache entries the
//! catalog does not know about, and every catalogued cache keeps its own
//! retention instead of being swept by the broad rule.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::paths::is_within;
use crate::probe::FsProbe;
use crate::rules::Pattern;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Entries visited before the walk stops and says so.
    pub max_entries: usize,
    /// Wall-clock budget. A cache tree on a slow disk can take minutes.
    pub time_budget: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // A real package manager cache is larger than it looks. `uv`'s
            // archive cache alone held 943,871 entries on the machine this was
            // measured on, and the earlier 200,000 stopped the walk before the
            // first planned item: `sweep clean` then reported nothing for a
            // directory holding 24 GiB, with only "scan incomplete" to say why.
            // Two million covers that cache twice over.
            //
            // The count is not what bounds a mistaken root - the wall clock
            // below is. A root of `/` still stops after 30 seconds.
            max_entries: 2_000_000,
            time_budget: Duration::from_secs(30),
        }
    }
}

/// Why a walk stopped. Only [`Stop::Complete`] means the entry list is the whole
/// subtree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Stop {
    #[default]
    Complete,
    EntryBudget,
    TimeBudget,
}

impl Stop {
    pub fn is_complete(self) -> bool {
        matches!(self, Stop::Complete)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    /// Entries emitted.
    pub emitted: usize,
    /// Symbolic links skipped: never followed, never deleted.
    pub symlinks: usize,
    /// Entries matched by an `exclude` pattern.
    pub excluded: usize,
    /// Entries protected by the user's ignore file.
    pub ignored: usize,
    /// Entries below a root another rule claims.
    pub claimed: usize,
    /// Entries on a different device than the rule root.
    pub other_device: usize,
    /// Entries that are themselves mount points.
    pub mount_points: usize,
    /// Directories whose contents could not be read.
    pub unreadable: usize,
    /// Directories at the depth limit, therefore not emitted.
    pub too_deep: usize,
    /// Entries not covered by the mount table. Unknown is refused, not assumed.
    pub unknown_mount: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub is_dir: bool,
    /// A symbolic link the walk was asked to include. Only `Spec::include_links`
    /// sets this, and only a whole-tree sweep asks: the sink unlinks the link
    /// itself and never what it points at.
    pub is_symlink: bool,
    /// Bytes accounted on disk (`st_blocks * 512`), the number `du` reports.
    pub bytes: u64,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: i64,
}

/// Why an entry was left alone.
///
/// These are not refusals by the policy - validation has its own reasons - but
/// facts the walker discovered. They matter to the caller because a directory
/// that still holds a blocked entry cannot be emptied, so planning it would only
/// produce a `directory_not_empty` refusal at the funnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlockKind {
    Excluded,
    Ignored,
    Claimed,
    Symlink,
    OtherDevice,
    MountPoint,
    UnknownMount,
    Unreadable,
    TooDeep,
}

impl BlockKind {
    pub fn code(self) -> &'static str {
        match self {
            BlockKind::Excluded => "excluded",
            BlockKind::Ignored => "ignored",
            BlockKind::Claimed => "claimed_by_another_rule",
            BlockKind::Symlink => "symlink",
            BlockKind::OtherDevice => "other_device",
            BlockKind::MountPoint => "mount_point",
            BlockKind::UnknownMount => "unknown_mount",
            BlockKind::Unreadable => "unreadable",
            BlockKind::TooDeep => "depth_limit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Relative to the walk base, so the caller can group by subtree.
    pub path: PathBuf,
    pub kind: BlockKind,
}

#[derive(Debug, Clone, Default)]
pub struct Collect {
    /// Post-order: every child appears before its parent.
    pub entries: Vec<Entry>,
    pub stop: Stop,
    pub stats: Stats,
    /// Entries that were deliberately not included, with the reason.
    pub blocked: Vec<Block>,
    /// Newest modification time seen, including the root of this walk.
    pub newest: i64,
    /// Accounted bytes of everything visited, for report-only lines.
    pub bytes: u64,
    pub missing_root: bool,
    pub not_a_directory: bool,
    /// The root itself could not be read (permissions, I/O). Distinct from a
    /// missing root: "we were denied" is not "there is nothing there".
    pub root_unreadable: bool,
}

impl Collect {
    /// True when the walk saw everything below `relative`.
    ///
    /// An exclusion, an unreadable directory or a depth limit means "there is
    /// more here than this list", and a directory whose contents are only partly
    /// known must not be scheduled for deletion.
    pub fn blocked_within(&self, relative: &Path) -> Option<&Block> {
        self.blocked
            .iter()
            .find(|block| block.path.starts_with(relative))
    }

    /// Every path at or above a blocked entry, as one set.
    ///
    /// [`Collect::blocked_within`] answers the same question one directory at a
    /// time, and that is one comparison per *(directory, block)* pair: a
    /// million-entry cache with a thousand blocks spent sixteen seconds of a
    /// preview there. The set is built once from the blocks, so asking costs one
    /// lookup instead of a scan. A directory is unplannable exactly when it is
    /// the block itself or an ancestor of one, which is what the parents of each
    /// block path are.
    ///
    /// Climbing stops at the first path the set already holds: inserting a path
    /// also inserted every ancestor of it, so the rest of that chain is there.
    pub fn blocked_ancestors(&self) -> std::collections::HashSet<&Path> {
        let mut set: std::collections::HashSet<&Path> =
            std::collections::HashSet::with_capacity(self.blocked.len() * 4);
        for block in &self.blocked {
            let mut current = Some(block.path.as_path());
            while let Some(path) = current {
                if !set.insert(path) {
                    break;
                }
                current = path.parent();
            }
        }
        set
    }

    /// Blocked entries grouped by their top-level component, for age decisions.
    pub fn blocked_under(&self, top: &Path) -> Vec<&Block> {
        self.blocked
            .iter()
            .filter(|block| block.path.starts_with(top))
            .collect()
    }
}

/// What to emit.
#[derive(Debug, Clone, Copy)]
pub enum Select<'a> {
    /// Every descendant, files and directories.
    Everything,
    /// Only files whose name matches one of `patterns`.
    Files(&'a [Pattern]),
}

/// Everything a walk needs besides the rule root and the probe.
pub struct Spec<'a> {
    /// Depth budget, counted from the root at 0.
    ///
    /// A directory at level `n` is entered while `n < depth`, and a directory
    /// that is entered is also emitted once its own children are done. So `1`
    /// reaches the root's children as *files* only (a directory there cannot be
    /// emptied and is reported as too deep), and `2` enters them and reports
    /// them. Files are emitted at any level the walk reaches, which is why
    /// `file-pattern` rules read `max_depth` as "how deep to look for a match".
    pub depth: usize,
    pub select: Select<'a>,
    pub exclude: &'a [Pattern],
    /// Roots claimed by other rules; their subtrees are never entered.
    pub skip_roots: &'a [PathBuf],
    /// Emit symbolic links instead of blocking their parents.
    ///
    /// Off by default, and that default is deliberate: a link inside a cache
    /// root is often the user's own arrangement (`~/.cache/foo -> /mnt/big/foo`)
    /// and deleting it frees nothing while breaking the setup. A build artifact
    /// is the other case: `node_modules/.bin` and a virtualenv's `bin/python3`
    /// are links the package manager writes, and a sweep that leaves them
    /// behind leaves a tree that looks installed but is not.
    pub include_links: bool,
    /// The user's ignore file, when one is installed.
    ///
    /// Checked per entry exactly like `exclude`, but with one difference that
    /// matters: a matched entry blocks its parent from being planned rather than
    /// being planned and then refused. That is what turns "you protected a file
    /// in here" into `left alone: 1 ignored` instead of a `directory_not_empty`
    /// refusal at the sink.
    pub ignore: Option<&'a crate::ignore::Ignore>,
    pub limits: &'a Limits,
}

impl<'a> Spec<'a> {
    pub fn new(depth: usize, limits: &'a Limits) -> Self {
        Self {
            depth,
            select: Select::Everything,
            exclude: &[],
            skip_roots: &[],
            include_links: false,
            ignore: None,
            limits,
        }
    }
}

pub(crate) struct Budget<'a> {
    limits: &'a Limits,
    charged: usize,
    started: Instant,
}

impl<'a> Budget<'a> {
    pub(crate) fn new(limits: &'a Limits) -> Self {
        Self {
            limits,
            charged: 0,
            started: Instant::now(),
        }
    }

    pub(crate) fn charge(&mut self) -> Result<(), Stop> {
        if self.charged >= self.limits.max_entries {
            return Err(Stop::EntryBudget);
        }
        self.charged += 1;
        if self.started.elapsed() >= self.limits.time_budget {
            return Err(Stop::TimeBudget);
        }
        Ok(())
    }
}

/// Walks `path`, emitting entries that live below `base`.
///
/// `base` is the rule root and is used for two things: `exclude` patterns are
/// matched against the path relative to it, and the depth limit is counted from
/// it. Passing a child of `base` lets the caller age-test one top-level entry at
/// a time while keeping pattern semantics identical.
///
/// `level` is the depth of `path` below `base`: `0` when the two are the same
/// directory, `1` for a direct child. The caller supplies it because aging one
/// top-level entry at a time re-roots the walk at that entry while the depth
/// limit keeps counting from the rule root.
pub fn collect(
    base: &Path,
    path: &Path,
    level: usize,
    spec: &Spec<'_>,
    probe: &dyn FsProbe,
) -> Collect {
    let mut out = Collect::default();
    let mut budget = Budget::new(spec.limits);

    let root_meta = match probe.symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) => {
            if error.kind() == std::io::ErrorKind::NotFound {
                out.missing_root = true;
            } else {
                out.stats.unreadable += 1;
            }
            return out;
        }
    };
    if root_meta.is_symlink() {
        out.stats.symlinks += 1;
        return out;
    }
    out.newest = root_meta.mtime;
    if !root_meta.is_dir() {
        out.not_a_directory = true;
        return out;
    }

    // `st_dev` of the root, not mountinfo's `major:minor`: a btrfs subvolume has
    // an anonymous device number that the mount table does not report, and a
    // mountinfo comparison would let the walk descend into one.
    let device = root_meta.dev;

    walk(
        base,
        path,
        level,
        device,
        spec,
        probe,
        &mut budget,
        &mut out,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn walk(
    base: &Path,
    directory: &Path,
    level: usize,
    device: u64,
    spec: &Spec<'_>,
    probe: &dyn FsProbe,
    budget: &mut Budget<'_>,
    out: &mut Collect,
) {
    let read = match std::fs::read_dir(directory) {
        Ok(read) => read,
        Err(_) => {
            out.stats.unreadable += 1;
            if directory == base {
                out.root_unreadable = true;
            } else {
                block(out, base, directory, BlockKind::Unreadable);
            }
            return;
        }
    };

    let mut children = Vec::new();
    for entry in read {
        match entry {
            Ok(entry) => children.push(entry.path()),
            Err(_) => {
                out.stats.unreadable += 1;
                block(out, base, directory, BlockKind::Unreadable);
            }
        }
    }
    // Sorted so two runs produce the same plan and the same hash, and so the
    // post-order grouping is stable.
    children.sort();

    for child in children {
        if let Err(stop) = budget.charge() {
            out.stop = stop;
            return;
        }

        let relative = child.strip_prefix(base).unwrap_or(&child);
        let meta = match probe.symlink_metadata(&child) {
            Ok(meta) => meta,
            Err(_) => {
                out.stats.unreadable += 1;
                block(out, base, &child, BlockKind::Unreadable);
                continue;
            }
        };
        if meta.is_symlink() {
            // Never followed. Whether the link itself is emitted depends on the
            // caller: a cache keeps its links, a build artifact does not.
            out.stats.symlinks += 1;
            if !spec.include_links || !matches!(spec.select, Select::Everything) {
                // A blocked link also blocks its parent from being emptied.
                block(out, base, &child, BlockKind::Symlink);
                continue;
            }
            out.entries.push(Entry {
                path: child,
                is_dir: false,
                is_symlink: true,
                bytes: meta.accounted_bytes(),
                mtime: meta.mtime,
            });
            out.stats.emitted += 1;
            out.bytes = out.bytes.saturating_add(meta.accounted_bytes());
            out.newest = out.newest.max(meta.mtime);
            continue;
        }

        if spec
            .exclude
            .iter()
            .any(|pattern| pattern.matches_relative(relative))
        {
            out.stats.excluded += 1;
            block(out, base, &child, BlockKind::Excluded);
            continue;
        }
        // The user's own protection comes before the catalog's exclusions are
        // reported, so a path named in the ignore file says so rather than
        // appearing as an ordinary excluded entry.
        if spec
            .ignore
            .is_some_and(|ignore| ignore.matched_exact(&child).is_some())
        {
            out.stats.ignored += 1;
            block(out, base, &child, BlockKind::Ignored);
            continue;
        }
        if spec.skip_roots.iter().any(|root| is_within(root, &child)) {
            out.stats.claimed += 1;
            block(out, base, &child, BlockKind::Claimed);
            continue;
        }

        if meta.dev != device {
            // A different `st_dev` below the root is a nested mount or another
            // btrfs subvolume. Its contents are not covered by this rule's
            // evidence, and validation would refuse each item anyway.
            out.stats.other_device += 1;
            block(out, base, &child, BlockKind::OtherDevice);
            continue;
        }
        // One lookup answers both questions: which mount covers this entry, and
        // whether the entry is the mount point itself. Asking separately meant
        // two scans of the table for every file in the tree.
        let Some(placement) = probe.mount_table().placement(&child) else {
            out.stats.unknown_mount += 1;
            block(out, base, &child, BlockKind::UnknownMount);
            continue;
        };
        if placement.is_mount_point {
            // A bind mount keeps the source device, so `st_dev` cannot see it.
            out.stats.mount_points += 1;
            block(out, base, &child, BlockKind::MountPoint);
            continue;
        }

        if meta.is_dir() {
            // `child_level` is the level of `child`. A directory at the depth
            // limit is not descended into, so it cannot be fully enumerated and
            // must not be emitted: `unlinkat` would fail with ENOTEMPTY.
            let child_level = level + 1;
            if child_level < spec.depth {
                walk(base, &child, child_level, device, spec, probe, budget, out);
                if matches!(spec.select, Select::Everything) {
                    out.entries.push(Entry {
                        path: child,
                        is_dir: true,
                        is_symlink: false,
                        bytes: meta.accounted_bytes(),
                        mtime: meta.mtime,
                    });
                    out.stats.emitted += 1;
                    out.bytes = out.bytes.saturating_add(meta.accounted_bytes());
                }
            } else if matches!(spec.select, Select::Everything) {
                out.stats.too_deep += 1;
                block(out, base, &child, BlockKind::TooDeep);
            }
            out.newest = out.newest.max(meta.mtime);
            if out.stop != Stop::Complete {
                return;
            }
            continue;
        }

        out.newest = out.newest.max(meta.mtime);
        if let Select::Files(patterns) = spec.select {
            if !patterns
                .iter()
                .any(|pattern| pattern.matches_relative(relative))
            {
                continue;
            }
        }
        out.entries.push(Entry {
            path: child,
            is_dir: false,
            is_symlink: false,
            bytes: meta.accounted_bytes(),
            mtime: meta.mtime,
        });
        out.stats.emitted += 1;
        out.bytes = out.bytes.saturating_add(meta.accounted_bytes());
    }
}

fn block(out: &mut Collect, base: &Path, path: &Path, kind: BlockKind) {
    // A block is only interesting as "something below this point was left
    // alone", so the path is stored relative to the rule root.
    if let Ok(relative) = path.strip_prefix(base) {
        if relative.as_os_str().is_empty() {
            return;
        }
        out.blocked.push(Block {
            path: relative.to_path_buf(),
            kind,
        });
    }
}

#[cfg(test)]
mod tests;
