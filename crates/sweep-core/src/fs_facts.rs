//! Filesystem facts measured at runtime, never assumed.
//!
//! Two questions must be answered before a delete is allowed:
//!
//! * Which mount does this path live on, and is it read-only, a mount point, or
//!   a different device than the rule root?
//! * Is this a copy-on-write filesystem, and does the path live under a
//!   snapshot directory?
//!
//! The second one is the reason this module exists at all: on btrfs, deleting a
//! file inside a snapshot's ancestry frees nothing and can destroy a rollback
//! point. The whole family is therefore report-only, decided from measured
//! facts rather than from a build-time assumption.

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::paths::{is_within_named, is_within_normalized, normalize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsType {
    Btrfs,
    Ext2,
    Ext3,
    Ext4,
    Xfs,
    Zfs,
    Bcachefs,
    Nilfs2,
    F2fs,
    Tmpfs,
    Overlay,
    Squashfs,
    Vfat,
    Ntfs,
    Other(String),
}

impl FsType {
    pub fn parse(name: &str) -> Self {
        match name {
            "btrfs" => Self::Btrfs,
            "ext2" => Self::Ext2,
            "ext3" => Self::Ext3,
            "ext4" => Self::Ext4,
            "xfs" => Self::Xfs,
            "zfs" => Self::Zfs,
            "bcachefs" => Self::Bcachefs,
            "nilfs2" => Self::Nilfs2,
            "f2fs" => Self::F2fs,
            "tmpfs" => Self::Tmpfs,
            "overlay" => Self::Overlay,
            "squashfs" => Self::Squashfs,
            "vfat" => Self::Vfat,
            "ntfs" | "ntfs3" => Self::Ntfs,
            other => Self::Other(other.to_string()),
        }
    }

    /// Copy-on-write families where freed bytes and reclaimed bytes differ.
    pub fn is_cow(&self) -> bool {
        matches!(
            self,
            Self::Btrfs | Self::Zfs | Self::Bcachefs | Self::Nilfs2
        )
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Ext2 => "ext2",
            Self::Ext3 => "ext3",
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
            Self::Zfs => "zfs",
            Self::Bcachefs => "bcachefs",
            Self::Nilfs2 => "nilfs2",
            Self::F2fs => "f2fs",
            Self::Tmpfs => "tmpfs",
            Self::Overlay => "overlay",
            Self::Squashfs => "squashfs",
            Self::Vfat => "vfat",
            Self::Ntfs => "ntfs",
            Self::Other(name) => name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MountOptions {
    pub read_only: bool,
    pub no_suid: bool,
    pub no_dev: bool,
    pub no_exec: bool,
}

/// One line of `/proc/self/mountinfo`, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub id: u32,
    pub parent_id: u32,
    pub device: (u32, u32),
    pub root: PathBuf,
    /// Normalized at parse time, so the prefix test in [`MountTable::find`] can
    /// be a byte comparison instead of a component walk.
    pub mount_point: PathBuf,
    pub options: MountOptions,
    pub fstype: FsType,
    pub source: String,
    pub super_options: Vec<String>,
}

impl MountInfo {
    /// Subvolume name from `subvol=` / `subvolid=` if the mount declares one.
    pub fn subvolume(&self) -> Option<&str> {
        self.super_options
            .iter()
            .find_map(|option| option.strip_prefix("subvol="))
    }
}

/// Visible mounts, sorted so lookups can find the longest matching prefix.
#[derive(Debug, Clone, Default)]
pub struct MountTable {
    mounts: Vec<MountInfo>,
}

impl MountTable {
    pub fn load() -> io::Result<Self> {
        let raw = crate::sys::read_mountinfo()?;
        Ok(Self::parse(&raw))
    }

    /// Parses mountinfo text. Malformed lines are skipped, never fatal: a
    /// partially readable table still gives us the mounts we need, and an
    /// unknown path is refused later by the "unknown mount" rule.
    ///
    /// ```
    /// use std::path::Path;
    /// use sweep_core::fs_facts::{FsType, MountTable};
    ///
    /// let raw = "26 1 0:23 / / rw,relatime - ext4 /dev/sda1 rw\n";
    /// let table = MountTable::parse(raw);
    /// let mount = table.find(Path::new("/var/cache")).expect("root mount");
    /// assert_eq!(mount.fstype, FsType::Ext4);
    /// ```
    pub fn parse(raw: &str) -> Self {
        let mut mounts: Vec<MountInfo> = raw.lines().filter_map(parse_line).collect();
        let by_id: HashMap<_, _> = mounts.iter().map(|mount| (mount.id, mount)).collect();
        // Mountinfo links stacked mounts to the lower mount at the same path.
        // Its line order and numeric IDs do not identify the visible layer.
        let covered: HashSet<_> = mounts
            .iter()
            .filter_map(|mount| {
                let parent = by_id.get(&mount.parent_id)?;
                (parent.id != mount.id && parent.mount_point == mount.mount_point)
                    .then_some(parent.id)
            })
            .collect();
        if !covered.is_empty() {
            let mut hidden = covered.clone();
            for mount in &mounts {
                let mut child = mount;
                // Bound the walk even if parsed input contains a parent cycle.
                for _ in 0..mounts.len() {
                    let Some(&parent) = by_id.get(&child.parent_id) else {
                        break;
                    };
                    if parent.id == child.id {
                        break;
                    }
                    if covered.contains(&parent.id) && child.mount_point != parent.mount_point {
                        hidden.insert(mount.id);
                        break;
                    }
                    child = parent;
                }
            }
            mounts.retain(|mount| !hidden.contains(&mount.id));
        }
        // Longest mount point first, so the first match is the closest mount.
        mounts.sort_by_key(|mount| std::cmp::Reverse(mount.mount_point.components().count()));
        Self { mounts }
    }

    pub fn mounts(&self) -> &[MountInfo] {
        &self.mounts
    }

    /// The mount whose mount point is the longest prefix of `path`.
    pub fn find(&self, path: &Path) -> Option<&MountInfo> {
        self.placement(path).map(|placement| placement.mount)
    }

    /// The mount covering `path`, and whether `path` is itself a mount point.
    ///
    /// One pass over the table answers both questions. `is_mount_point` is a
    /// separate lookup only because callers used to ask it separately: the
    /// longest matching prefix of a path that is a mount point *is* that mount
    /// point, so the equality is already in hand.
    ///
    /// Every candidate path goes through here, so the prefix test is
    /// [`is_within_normalized`]: a byte comparison against the mount point,
    /// which [`MountTable::parse`] normalized.
    pub fn placement(&self, path: &Path) -> Option<Placement<'_>> {
        let normalized = normalize(path);
        self.placement_normalized(&normalized)
    }

    /// [`MountTable::placement`] for a path that is already normalized.
    pub fn placement_normalized(&self, normalized: &Path) -> Option<Placement<'_>> {
        let mount = self
            .mounts
            .iter()
            .find(|mount| is_within_normalized(&mount.mount_point, normalized))?;
        Some(Placement {
            mount,
            is_mount_point: mount.mount_point == normalized,
        })
    }

    /// True when `path` is exactly a mount point. Such a path is never a
    /// deletion target: removing it would either fail or cross a boundary.
    pub fn is_mount_point(&self, path: &Path) -> bool {
        self.placement(path)
            .is_some_and(|placement| placement.is_mount_point)
    }

    /// True when `path` is inside a directory that holds whole-filesystem
    /// snapshots, on the mount it lives on.
    pub fn is_snapshot_path(&self, path: &Path) -> bool {
        self.is_snapshot_path_normalized(&normalize(path))
    }

    /// [`MountTable::is_snapshot_path`] for a path that is already normalized.
    ///
    /// The exact test needs the covering mount's path, and building it per
    /// candidate is what made this expensive. Every snapshot directory name
    /// contains `snapshots` or `timeshift`, so a path that contains neither
    /// cannot be inside one and the mount lookup is skipped entirely.
    pub fn is_snapshot_path_normalized(&self, normalized: &Path) -> bool {
        let bytes = normalized.as_os_str().as_bytes();
        if !contains(bytes, b"snapshots") && !contains(bytes, b"timeshift") {
            return false;
        }
        let Some(placement) = self.placement_normalized(normalized) else {
            return false;
        };
        is_snapshot_path_under(&placement.mount.mount_point, normalized)
    }

    /// Measured facts for `path`, or `None` when no mount covers it.
    pub fn facts(&self, path: &Path) -> Option<FsFacts> {
        let mount = self.find(path)?;
        Some(FsFacts {
            fstype: mount.fstype.clone(),
            options: mount.options,
            is_cow: mount.fstype.is_cow(),
            snapshot_candidates: snapshot_candidates(&mount.mount_point),
            mount_point: mount.mount_point.clone(),
            device: mount.device,
        })
    }
}

/// What the mount table says about one path.
#[derive(Debug, Clone, Copy)]
pub struct Placement<'a> {
    pub mount: &'a MountInfo,
    /// The path is the mount point itself, not merely inside it.
    pub is_mount_point: bool,
}

/// Directories that hold whole-filesystem snapshots. They are protected even
/// when they do not exist yet, so a snapshot created mid-run cannot be swept.
const SNAPSHOT_ROOTS: [&str; 4] = [
    "/.snapshots",
    "/@snapshots",
    "/timeshift",
    "/var/lib/timeshift",
];

/// Snapshot directory names a filesystem keeps at the top of its mount point.
const SNAPSHOT_NAMES: [&str; 2] = [".snapshots", "@snapshots"];

fn snapshot_candidates(mount_point: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = SNAPSHOT_ROOTS.iter().map(PathBuf::from).collect();
    for name in SNAPSHOT_NAMES {
        let candidate = mount_point.join(name);
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

/// The exact snapshot test, without building the candidate list.
///
/// `path` must be normalized. Used by [`MountTable::is_snapshot_path`], which
/// runs once per candidate and cannot afford a `Vec` of six paths each time.
fn is_snapshot_path_under(mount_point: &Path, path: &Path) -> bool {
    SNAPSHOT_ROOTS
        .iter()
        .any(|root| is_within_normalized(Path::new(root), path))
        || SNAPSHOT_NAMES
            .iter()
            .any(|name| is_within_named(mount_point, path, name))
}

/// Substring search, used to skip the snapshot lookup for the overwhelming
/// majority of paths that cannot be inside a snapshot directory.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsFacts {
    pub fstype: FsType,
    pub options: MountOptions,
    pub is_cow: bool,
    pub snapshot_candidates: Vec<PathBuf>,
    pub mount_point: PathBuf,
    pub device: (u32, u32),
}

impl FsFacts {
    /// True when `path` is inside a snapshot directory. Report-only territory.
    ///
    /// [`FsFacts::snapshot_candidates`] is the same list in the form `sweep
    /// doctor` prints; the decision goes through the shared test so the printed
    /// list and the refusal cannot drift apart.
    pub fn is_snapshot_path(&self, path: &Path) -> bool {
        let normalized = normalize(path);
        is_snapshot_path_under(&self.mount_point, &normalized)
    }
}

fn parse_line(line: &str) -> Option<MountInfo> {
    let (before, after) = line.split_once(" - ")?;
    let mut fields = before.split(' ');
    let id = fields.next()?.parse().ok()?;
    let parent_id = fields.next()?.parse().ok()?;
    let device = parse_device(fields.next()?)?;
    let root = PathBuf::from(unescape(fields.next()?));
    let mount_point = normalize(&PathBuf::from(unescape(fields.next()?)));
    let options = parse_options(fields.next()?);

    let mut rest = after.split(' ');
    let fstype = FsType::parse(rest.next()?);
    let source = unescape(rest.next()?);
    let super_options = rest
        .flat_map(|field| field.split(','))
        .map(str::to_string)
        .collect();

    Some(MountInfo {
        id,
        parent_id,
        device,
        root,
        mount_point,
        options,
        fstype,
        source,
        super_options,
    })
}

fn parse_device(field: &str) -> Option<(u32, u32)> {
    let (major, minor) = field.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn parse_options(field: &str) -> MountOptions {
    let mut options = MountOptions::default();
    for option in field.split(',') {
        match option {
            "ro" => options.read_only = true,
            "nosuid" => options.no_suid = true,
            "nodev" => options.no_dev = true,
            "noexec" => options.no_exec = true,
            _ => {}
        }
    }
    options
}

/// Decodes the octal escapes mountinfo uses for space, tab, newline and
/// backslash. A literal `\040` in a directory name arrives escaped twice, which
/// is why this only looks at exactly three octal digits.
pub fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let digits = &bytes[index + 1..index + 4];
            if (b'0'..=b'3').contains(&digits[0])
                && (b'0'..=b'7').contains(&digits[1])
                && (b'0'..=b'7').contains(&digits[2])
            {
                let value = (digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + (digits[2] - b'0');
                out.push(value);
                index += 4;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
23 1 0:22 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
36 35 8:2 / / rw,noatime - ext4 /dev/sda2 rw
41 36 8:5 / /home rw,relatime - btrfs /dev/sda5 rw,subvol=/@home
52 36 0:45 / /var/cache rw,relatime - tmpfs tmpfs rw
";

    #[test]
    fn parses_the_documented_fields() {
        let table = MountTable::parse(SAMPLE);
        assert_eq!(table.mounts().len(), 4);
        let root = table.find(Path::new("/etc/hosts")).unwrap();
        assert_eq!(root.mount_point, PathBuf::from("/"));
        assert_eq!(root.fstype, FsType::Ext4);
        assert_eq!(root.device, (8, 2));
        assert!(!root.options.read_only);
    }

    #[test]
    fn finds_the_longest_matching_mount() {
        let table = MountTable::parse(SAMPLE);
        let home = table.find(Path::new("/home/u/.cache")).unwrap();
        assert_eq!(home.mount_point, PathBuf::from("/home"));
        assert_eq!(home.fstype, FsType::Btrfs);
        assert_eq!(home.subvolume(), Some("/@home"));
    }

    #[test]
    fn stacked_mounts_use_the_visible_layer_and_its_children() {
        let root = "1 1 8:2 / / rw - ext4 /dev/root rw";
        let lower = "40 1 0:40 / /tmp ro - tmpfs tmpfs rw";
        let hidden = "41 40 0:41 / /tmp/hidden ro - tmpfs tmpfs rw";
        let upper = "20 40 0:20 / /tmp rw - tmpfs tmpfs rw";
        let visible = "21 20 0:21 / /tmp/visible ro - tmpfs tmpfs rw";

        for lines in [
            [root, lower, hidden, upper, visible],
            [visible, upper, hidden, lower, root],
        ] {
            let table = MountTable::parse(&lines.join("\n"));
            let path = Path::new("/tmp/hidden/file");
            let mount = table.find(path).unwrap();
            assert_eq!(mount.id, 20);
            assert!(!mount.options.read_only);
            assert!(!table.is_mount_point(Path::new("/tmp/hidden")));
            assert!(table.is_mount_point(Path::new("/tmp")));
            let mount = table.find(Path::new("/tmp/visible/file")).unwrap();
            assert_eq!(mount.id, 21);
            assert!(mount.options.read_only);
        }
    }

    #[test]
    fn writable_lower_mount_does_not_bypass_read_only_upper_mount() {
        let table = MountTable::parse(
            "1 1 8:2 / / rw - ext4 /dev/root rw\n20 1 0:20 / /tmp rw - tmpfs tmpfs rw\n30 20 0:30 / /tmp ro - tmpfs tmpfs rw",
        );
        assert!(
            table
                .find(Path::new("/tmp/file"))
                .unwrap()
                .options
                .read_only
        );
    }

    #[test]
    fn detects_mount_points_exactly() {
        let table = MountTable::parse(SAMPLE);
        assert!(table.is_mount_point(Path::new("/home")));
        assert!(!table.is_mount_point(Path::new("/home/u")));
    }

    #[test]
    fn cow_families_are_reported() {
        let table = MountTable::parse(SAMPLE);
        let facts = table.facts(Path::new("/home/u")).unwrap();
        assert!(facts.is_cow);
        let root = table.facts(Path::new("/etc")).unwrap();
        assert!(!root.is_cow);
    }

    #[test]
    fn snapshot_paths_are_recognised() {
        let table = MountTable::parse(SAMPLE);
        let facts = table.facts(Path::new("/home/u")).unwrap();
        assert!(facts.is_snapshot_path(Path::new("/home/.snapshots/17/snapshot")));
        assert!(facts.is_snapshot_path(Path::new("/.snapshots/3/snapshot/home/u")));
        assert!(!facts.is_snapshot_path(Path::new("/home/u/.cache")));
    }

    #[test]
    fn read_only_flag_is_parsed() {
        let line = "1 0 8:1 / /mnt rw,relatime - ext4 /dev/sdb1 ro";
        let table = MountTable::parse(line);
        // `ro` in the super options is not the per-mount flag; the per-mount
        // field stays authoritative.
        assert!(!table.mounts()[0].options.read_only);
        let mounted_ro = "1 0 8:1 / /mnt ro,relatime - ext4 /dev/sdb1 rw";
        assert!(MountTable::parse(mounted_ro).mounts()[0].options.read_only);
    }

    #[test]
    fn escaped_paths_are_decoded() {
        let line = "1 0 8:1 / /media/My\\040Disk rw - ext4 /dev/sdb1 rw";
        let table = MountTable::parse(line);
        assert_eq!(
            table.mounts()[0].mount_point,
            PathBuf::from("/media/My Disk")
        );
    }

    #[test]
    fn malformed_lines_are_skipped_not_fatal() {
        let table = MountTable::parse("garbage\n\nno separator here\n");
        assert!(table.mounts().is_empty());
    }

    #[test]
    fn unknown_path_without_a_mount_is_none() {
        let table = MountTable::default();
        assert!(table.facts(Path::new("/home/u")).is_none());
    }

    #[test]
    fn out_of_range_octal_escape_does_not_overflow() {
        assert_eq!(unescape("'\\4000zz"), "'\\4000zz");
        assert_eq!(unescape("\\777"), "\\777");
        assert_eq!(unescape("\\377"), "\u{FFFD}");
    }
}
