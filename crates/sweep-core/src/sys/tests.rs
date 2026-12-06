use super::*;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

/// The only three outcomes that matter to the caller.
#[derive(Debug, PartialEq, Eq)]
enum Opened {
    Yes,
    Symlink,
    Failed,
}

fn classify(result: &Result<OwnedFd, OpenDirError>) -> Opened {
    match result {
        Ok(_) => Opened::Yes,
        Err(OpenDirError::SymlinkRefused) => Opened::Symlink,
        Err(OpenDirError::Io(_)) => Opened::Failed,
    }
}

/// Both directory-open paths must reach the same verdict.
///
/// `openat2` is the fast path and the only one that carries
/// `RESOLVE_NO_SYMLINKS` natively; the component walk emulates it with
/// `O_NOFOLLOW` per component. If they ever disagree, a kernel without
/// `openat2` would silently lose a safety property, so this runs against the
/// real filesystem rather than a fixture.
#[test]
fn kernels_agree_on_every_component_shape() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let real = root.join("real");
    std::fs::create_dir_all(real.join("inner")).expect("mkdir");
    let link = root.join("link");
    symlink(&real, &link).expect("symlink");
    let dangling = root.join("dangling");
    symlink(root.join("does-not-exist"), &dangling).expect("symlink");
    let file = root.join("a-file");
    std::fs::write(&file, b"x").expect("write");

    let cases: Vec<PathBuf> = vec![
        PathBuf::from("/"),
        root.to_path_buf(),
        real.clone(),
        real.join("inner"),
        link.clone(),
        link.join("inner"),
        dangling.clone(),
        file.clone(),
        file.join("beneath-a-file"),
        root.join("missing"),
    ];

    for path in cases {
        assert_eq!(
            classify(&openat2_dir(&path)),
            classify(&component_walk_dir(&path)),
            "{}: openat2 and the component walk disagree",
            path.display()
        );
    }
}

#[test]
fn a_move_never_replaces_a_name_that_appeared_under_it() {
    let temp = tempfile::tempdir().expect("tempdir");
    let from_dir = temp.path().join("from");
    let to_dir = temp.path().join("to");
    std::fs::create_dir_all(&from_dir).expect("mkdir");
    std::fs::create_dir_all(&to_dir).expect("mkdir");
    std::fs::write(from_dir.join("notes.txt"), b"mine").expect("write");
    std::fs::write(to_dir.join("notes.txt"), b"theirs").expect("write");

    let from = open_dir_nofollow(&from_dir).expect("handle");
    let to = open_dir_nofollow(&to_dir).expect("handle");
    let error = rename_beneath(&from, OsStr::new("notes.txt"), &to, OsStr::new("notes.txt"))
        .expect_err("the name is taken");

    assert_eq!(
        error.raw_os_error(),
        Some(libc::EEXIST),
        "the refusal is the one the caller retries on, not a silent replace"
    );
    assert_eq!(
        std::fs::read(from_dir.join("notes.txt")).expect("source"),
        b"mine",
        "the entry that was being moved is still where it was"
    );
    assert_eq!(
        std::fs::read(to_dir.join("notes.txt")).expect("destination"),
        b"theirs",
        "the payload that arrived first is untouched"
    );
}

#[test]
fn a_symlinked_component_is_refused_by_both_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let real = root.join("real");
    std::fs::create_dir_all(&real).expect("mkdir");
    let link = root.join("link");
    symlink(&real, &link).expect("symlink");

    assert!(matches!(
        openat2_dir(&link),
        Err(OpenDirError::SymlinkRefused)
    ));
    assert!(matches!(
        component_walk_dir(&link),
        Err(OpenDirError::SymlinkRefused)
    ));
}

#[test]
fn a_plain_directory_is_opened_by_both_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let nested = temp.path().join("a/b/c");
    std::fs::create_dir_all(&nested).expect("mkdir");
    assert!(openat2_dir(&nested).is_ok());
    assert!(component_walk_dir(&nested).is_ok());
}

#[test]
fn unlink_beneath_removes_one_entry_and_stops() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().join("d");
    std::fs::create_dir_all(dir.join("child")).expect("mkdir");
    std::fs::write(dir.join("child/keep"), b"x").expect("write");

    let fd = open_dir_nofollow(&dir).expect("open");
    // A non-empty directory must fail rather than recurse.
    let error = unlink_beneath(&fd, OsStr::new("child"), true).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOTEMPTY));
    assert!(dir.join("child/keep").exists());

    std::fs::remove_file(dir.join("child/keep")).expect("cleanup");
    unlink_beneath(&fd, OsStr::new("child"), true).expect("empty directory goes");
    assert!(!dir.join("child").exists());
}

#[test]
fn makedev_matches_the_glibc_encoding() {
    // Compare against glibc's own encoder: `st_dev` and the `major:minor`
    // pair in mountinfo must be encoded identically or every path looks
    // like it lives on another device.
    for (major, minor) in [(0, 0), (8, 2), (0, 20), (8, 300), (259, 7), (4095, 255)] {
        assert_eq!(
            makedev(major, minor),
            libc::makedev(major, minor),
            "dev_t encoding differs for {major}:{minor}"
        );
    }
}

#[test]
fn statvfs_reports_a_sane_space_profile() {
    // Real syscall on the real root: a wrapper that cannot report free space
    // is not a wrapper anyone can build a summary from.
    let space = statvfs_space(Path::new("/")).expect("statvfs on /");
    assert!(space.total > 0, "total: {space:?}");
    assert!(space.block_size > 0, "block_size: {space:?}");
    assert!(space.free <= space.total, "free: {space:?}");
    assert!(
        space.avail <= space.free,
        "available-to-user must not exceed free: {space:?}"
    );
}

#[test]
fn statvfs_on_a_missing_path_is_an_error_not_a_zero() {
    // A zeroed `Space` would report "this filesystem is full", which is a
    // worse lie than an error the caller can report.
    let error =
        statvfs_space(Path::new("/definitely/not/here")).expect_err("a missing path must error");
    assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
}

#[test]
fn a_path_with_a_nul_byte_is_rejected_before_the_syscall() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let path = Path::new(OsStr::from_bytes(b"/tmp/a\0b"));
    assert_eq!(
        statvfs_space(path).expect_err("NUL must be refused").kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        is_immutable(path).expect_err("NUL must be refused").kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(matches!(open_dir_nofollow(path), Err(OpenDirError::Io(_))));
}

#[test]
fn a_relative_path_is_refused_by_the_directory_opener() {
    // A relative parent would be resolved against a working directory the
    // caller did not choose, so it must never reach a syscall.
    let error =
        open_dir_nofollow(Path::new("relative/dir")).expect_err("relative paths must be refused");
    match error {
        OpenDirError::Io(error) => {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput)
        }
        OpenDirError::SymlinkRefused => panic!("a relative path is not a symlink"),
    }
}

#[test]
fn immutable_flag_is_readable_for_files_and_directories() {
    // Both shapes must answer, because sweep validates both. `false` is the
    // expected answer for a file we just created; the point is that the probe
    // completes instead of erroring out and blocking every cleanup.
    let temp = tempfile::tempdir().expect("tempdir");
    let file = temp.path().join("plain.txt");
    std::fs::write(&file, b"x").expect("write");

    assert!(!is_immutable(&file).expect("file probe"));
    assert!(!is_immutable(temp.path()).expect("dir probe"));
    assert_eq!(
        is_immutable(&temp.path().join("missing"))
            .expect_err("missing path must error")
            .raw_os_error(),
        Some(libc::ENOENT)
    );
}

#[test]
fn a_symlink_is_never_followed_when_reading_the_flag() {
    // O_NOFOLLOW makes the probe report the link itself (ELOOP), never the
    // target's flags. Following it would let a link decide whether a delete
    // is allowed.
    let temp = tempfile::tempdir().expect("tempdir");
    let target = temp.path().join("target");
    std::fs::write(&target, b"x").expect("write");
    let link = temp.path().join("link");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");

    let error = is_immutable(&link).expect_err("a symlink must not be followed");
    assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
}

#[test]
fn open_dir_errors_describe_themselves() {
    // These strings surface in `--json` detail fields.
    let symlink = OpenDirError::SymlinkRefused.to_string();
    assert!(symlink.contains("symbolic link"), "{symlink}");

    let io = OpenDirError::Io(io::Error::from_raw_os_error(libc::EACCES)).to_string();
    assert!(!io.is_empty());
}

#[test]
fn process_inspection_finds_this_process() {
    // The `/proc` helpers are how "is this file open" is answered; a
    // missing `/proc` must degrade to an empty result, not a panic.
    let pids = list_pids();
    assert!(!pids.is_empty(), "no processes visible in /proc");
    let me = std::process::id();
    assert!(pids.contains(&me), "this process missing from /proc");

    let name = read_process_name(me).expect("/proc/self/comm");
    assert!(!name.is_empty(), "process name is empty");
    assert!(!name.contains('\n'), "name must be trimmed: {name:?}");

    // An unreadable fd table belongs to another user; it yields nothing
    // rather than failing the whole scan.
    assert_eq!(list_fds(0), Vec::<u32>::new());
}
