use super::*;
use crate::probe::RealProbe;
use std::fs::{File, FileTimes};
use std::time::{SystemTime, UNIX_EPOCH};

fn fixture() -> (tempfile::TempDir, RealProbe) {
    let temp = tempfile::tempdir().expect("temp dir");
    let probe = RealProbe::new().expect("probe").with_open_scan();
    (temp, probe)
}

fn touch(root: &Path, relative: &str, body: &str) -> PathBuf {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("parents");
    std::fs::write(&path, body).expect("write");
    path
}

fn age(path: &Path, days: i64) {
    let when = SystemTime::now() - Duration::from_secs((days.max(0) as u64) * 86_400);
    // Read-only is enough for `futimens`, and the target may be a directory.
    let file = File::open(path).expect("open");
    file.set_times(FileTimes::new().set_modified(when))
        .expect("set mtime");
}

fn limits() -> Limits {
    Limits {
        max_entries: 10_000,
        time_budget: Duration::from_secs(30),
    }
}

#[test]
fn children_are_emitted_before_their_parent() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "a/one.txt", "1");
    touch(&root, "a/two.txt", "2");
    touch(&root, "b/three.txt", "3");

    let specs = limits();
    let spec = Spec::new(8, &specs);
    let collected = collect(&root, &root, 0, &spec, &probe);
    assert_eq!(collected.stop, Stop::Complete);

    let paths: Vec<String> = collected
        .entries
        .iter()
        .map(|entry| {
            entry
                .path
                .strip_prefix(&root)
                .unwrap()
                .display()
                .to_string()
        })
        .collect();
    assert_eq!(
        paths,
        vec!["a/one.txt", "a/two.txt", "a", "b/three.txt", "b"]
    );
}

#[test]
fn symbolic_links_are_never_followed_or_emitted() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "keep").unwrap();
    touch(&root, "real.txt", "x");
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

    let specs = limits();
    let spec = Spec::new(8, &specs);
    let collected = collect(&root, &root, 0, &spec, &probe);
    assert_eq!(collected.stats.symlinks, 1);
    assert!(collected
        .entries
        .iter()
        .all(|entry| entry.path.file_name() != Some("keep.txt".as_ref())));
    assert!(std::fs::symlink_metadata(root.join("link")).is_ok());
}

#[test]
fn a_link_is_emitted_only_when_the_caller_asks_for_links() {
    // Two callers, two answers. A cache keeps the user's own arrangement
    // untouched; a build artifact has to take the links the package manager
    // wrote, or the tree still looks installed.
    let (temp, probe) = fixture();
    let root = temp.path().join("node_modules");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "keep").unwrap();
    touch(&root, ".bin/tool", "#!/bin/sh\n");
    std::os::unix::fs::symlink(&outside, root.join(".bin/link")).unwrap();

    let specs = limits();
    let strict = Spec::new(8, &specs);
    let kept = collect(&root, &root, 0, &strict, &probe);
    assert!(
        kept.entries
            .iter()
            .all(|entry| entry.path.file_name() != Some("link".as_ref())),
        "a link is not emitted by default"
    );
    assert_eq!(
        kept.blocked_within(Path::new(".bin"))
            .map(|block| block.kind),
        Some(BlockKind::Symlink),
        "and its parent cannot be reported empty"
    );

    let mut loose = Spec::new(8, &specs);
    loose.include_links = true;
    let taken = collect(&root, &root, 0, &loose, &probe);
    let link = taken
        .entries
        .iter()
        .find(|entry| entry.path.file_name() == Some("link".as_ref()))
        .expect("the link itself is emitted");
    assert!(link.is_symlink, "and it is recorded as a link");
    assert!(
        taken
            .entries
            .iter()
            .all(|entry| entry.path.file_name() != Some("keep.txt".as_ref())),
        "emitting a link must never follow it"
    );
    assert!(
        taken.blocked.is_empty(),
        "a walk that takes its links has nothing blocked: {:?}",
        taken.blocked
    );
}

#[test]
fn exclude_prunes_a_whole_subtree() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "keep/a.txt", "a");
    touch(&root, "virtualenvs/lib/python/x.py", "x");

    let exclude = vec![Pattern::new("virtualenvs").unwrap()];
    let specs = limits();
    let mut spec = Spec::new(8, &specs);
    spec.exclude = &exclude;
    let collected = collect(&root, &root, 0, &spec, &probe);

    assert_eq!(collected.stats.excluded, 1);
    let names: Vec<String> = collected
        .entries
        .iter()
        .map(|entry| {
            entry
                .path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_string()
        })
        .collect();
    assert!(!names.iter().any(|name| name == "virtualenvs"));
    assert!(names.iter().any(|name| name == "a.txt"));
}

#[test]
fn a_claimed_root_is_never_entered() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "uv/archive.bin", "u");
    touch(&root, "unknown/blob.bin", "b");

    let claimed = vec![root.join("uv")];
    let specs = limits();
    let mut spec = Spec::new(8, &specs);
    spec.skip_roots = &claimed;
    let collected = collect(&root, &root, 0, &spec, &probe);

    assert_eq!(collected.stats.claimed, 1);
    assert!(collected
        .entries
        .iter()
        .all(|entry| !entry.path.starts_with(root.join("uv"))));
    assert!(collected
        .entries
        .iter()
        .any(|entry| entry.path.ends_with("blob.bin")));
}

#[test]
fn the_entry_budget_stops_the_walk_and_says_so() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    for index in 0..50 {
        touch(&root, &format!("f{index}.txt"), "x");
    }

    let specs = Limits {
        max_entries: 10,
        time_budget: Duration::from_secs(30),
    };
    let spec = Spec::new(8, &specs);
    let collected = collect(&root, &root, 0, &spec, &probe);
    assert_eq!(collected.stop, Stop::EntryBudget);
    assert!(collected.entries.len() < 50);
    assert!(!collected.stop.is_complete());
}

#[test]
fn the_default_entry_budget_covers_a_real_package_cache() {
    // `uv`'s archive cache held 943,871 entries on the machine this was
    // measured on. A default below that stops the walk before the first
    // planned item, which is how 24 GiB became invisible: the rule reported
    // `scan_incomplete` and planned nothing, run after run.
    assert!(
        Limits::default().max_entries > 943_871,
        "the default entry budget must cover the largest real cache measured; \
         lowering it hides whole directories behind `scan_incomplete`"
    );
}

#[test]
fn the_time_budget_stops_the_walk() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "a.txt", "x");

    let specs = Limits {
        max_entries: 1_000,
        time_budget: Duration::ZERO,
    };
    let spec = Spec::new(8, &specs);
    let collected = collect(&root, &root, 0, &spec, &probe);
    assert_eq!(collected.stop, Stop::TimeBudget);
}

#[test]
fn the_depth_limit_skips_a_directory_it_cannot_empty() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "one/two/three.txt", "x");

    let specs = limits();
    let spec = Spec::new(2, &specs);
    let collected = collect(&root, &root, 0, &spec, &probe);
    // `one` is emitted (its child `two` is at the limit and is not).
    assert!(collected
        .entries
        .iter()
        .any(|entry| entry.path.ends_with("one")));
    assert!(!collected
        .entries
        .iter()
        .any(|entry| entry.path.ends_with("two")));
    assert!(collected.stats.too_deep >= 1);
}

#[test]
fn file_selection_never_emits_directories() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "a/x.log", "x");
    touch(&root, "a/y.txt", "y");

    let patterns = vec![Pattern::new("*.log").unwrap()];
    let specs = limits();
    let mut spec = Spec::new(8, &specs);
    spec.select = Select::Files(&patterns);
    let collected = collect(&root, &root, 0, &spec, &probe);

    assert_eq!(collected.entries.len(), 1);
    assert!(collected.entries[0].path.ends_with("x.log"));
    assert!(collected.entries.iter().all(|entry| !entry.is_dir));
}

#[test]
fn newest_mtime_covers_the_whole_subtree() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    let old = touch(&root, "app/old.bin", "o");
    let fresh = touch(&root, "app/nested/fresh.bin", "f");
    age(&old, 90);
    age(&root.join("app/nested"), 90);
    age(&root.join("app"), 90);

    let specs = limits();
    let spec = Spec::new(8, &specs);
    let collected = collect(&root, &root.join("app"), 1, &spec, &probe);
    let cutoff = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 30 * 86_400;
    assert!(
        collected.newest > cutoff,
        "a fresh nested file must keep the subtree"
    );
    assert!(std::fs::metadata(fresh).is_ok());
}

#[test]
fn an_excluded_entry_blocks_every_ancestor_up_to_the_root() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "app/old.txt", "old");
    touch(&root, "app/keep/fresh.txt", "fresh");

    let exclude = vec![Pattern::new("app/keep").unwrap()];
    let specs = limits();
    let mut spec = Spec::new(8, &specs);
    spec.exclude = &exclude;
    let collected = collect(&root, &root, 1, &spec, &probe);

    let block = collected
        .blocked_within(Path::new("app"))
        .expect("an excluded child blocks its parent");
    assert_eq!(block.kind, BlockKind::Excluded);
    assert!(collected.blocked_within(Path::new("app/keep")).is_some());
    assert!(collected.blocked_within(Path::new("app/other")).is_none());
}

#[test]
fn the_block_index_agrees_with_asking_one_directory_at_a_time() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "app/old.txt", "old");
    touch(&root, "app/keep/fresh.txt", "fresh");
    touch(&root, "other/lib/x.bin", "x");
    touch(&root, "free/deep/file.txt", "f");

    let exclude = vec![
        Pattern::new("app/keep").unwrap(),
        Pattern::new("other/lib").unwrap(),
    ];
    let specs = limits();
    let mut spec = Spec::new(8, &specs);
    spec.exclude = &exclude;
    let collected = collect(&root, &root, 1, &spec, &probe);

    let index = collected.blocked_ancestors();
    // The root's own relative path is empty, and it is blocked by anything
    // below it; a directory the walk never reached is not blocked.
    let mut checked = vec![
        PathBuf::from(""),
        PathBuf::from("app"),
        PathBuf::from("app/keep"),
        PathBuf::from("app/other"),
        PathBuf::from("free"),
        PathBuf::from("free/deep"),
        PathBuf::from("other"),
    ];
    for entry in &collected.entries {
        checked.push(
            entry
                .path
                .strip_prefix(&root)
                .expect("inside")
                .to_path_buf(),
        );
    }

    for relative in &checked {
        assert_eq!(
            index.contains(relative.as_path()),
            collected.blocked_within(relative).is_some(),
            "the index and the per-directory scan disagree about {:?}",
            relative
        );
    }
}

#[test]
fn an_ignored_entry_blocks_every_ancestor_up_to_the_root() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "app/old.txt", "old");
    touch(&root, "app/mine/fresh.txt", "fresh");

    // The walk does not know where `$HOME` is, so the pattern is anchored to
    // the fixture root by naming the whole path.
    let ignore = crate::ignore::Ignore::parse(temp.path(), "cache/app/mine\n", "ignore").unwrap();
    let specs = limits();
    let mut spec = Spec::new(8, &specs);
    spec.ignore = Some(&ignore);
    let collected = collect(&root, &root, 1, &spec, &probe);

    assert_eq!(collected.stats.ignored, 1);
    let block = collected
        .blocked_within(Path::new("app"))
        .expect("an ignored child blocks its parent");
    assert_eq!(block.kind, BlockKind::Ignored);
    assert!(
        !collected
            .entries
            .iter()
            .any(|entry| entry.path.ends_with("app/mine")),
        "an ignored directory is never entered"
    );
}

#[test]
fn a_symlink_blocks_the_directory_that_contains_it() {
    let (temp, probe) = fixture();
    let root = temp.path().join("cache");
    touch(&root, "app/old.txt", "old");
    std::os::unix::fs::symlink("/etc/passwd", root.join("app/link")).unwrap();

    let specs = limits();
    let spec = Spec::new(8, &specs);
    let collected = collect(&root, &root, 1, &spec, &probe);
    let block = collected
        .blocked_within(Path::new("app"))
        .expect("a symlink blocks its parent");
    assert_eq!(block.kind, BlockKind::Symlink);
}

#[test]
fn a_missing_root_is_reported_not_guessed() {
    let (temp, probe) = fixture();
    let specs = limits();
    let spec = Spec::new(8, &specs);
    let collected = collect(temp.path(), &temp.path().join("absent"), 1, &spec, &probe);
    assert!(collected.missing_root);
    assert!(collected.entries.is_empty());
    assert_eq!(collected.stop, Stop::Complete);
}

#[test]
fn a_file_root_is_not_a_directory_to_sweep() {
    let (temp, probe) = fixture();
    let file = touch(temp.path(), "file.txt", "x");
    let specs = limits();
    let spec = Spec::new(8, &specs);
    let collected = collect(temp.path(), &file, 1, &spec, &probe);
    assert!(collected.not_a_directory);
    assert!(collected.entries.is_empty());
}
