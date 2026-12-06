use super::*;

fn xdg_at(home: &Path) -> Xdg {
    Xdg::resolve(|key| match key {
        "HOME" => Some(home.as_os_str().to_os_string()),
        _ => None,
    })
    .expect("home")
}

fn fixture() -> (tempfile::TempDir, Xdg, Trash) {
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    std::fs::create_dir_all(xdg.home.join("work")).expect("mkdir");
    let trash = Trash::open(&xdg).expect("trash");
    (temp, xdg, trash)
}

#[test]
fn a_file_arrives_in_the_trash_with_a_restore_record() {
    let (_temp, xdg, trash) = fixture();
    let file = xdg.home.join("work/notes.txt");
    std::fs::write(&file, b"hello").expect("write");

    let moved = trash.send(&file, &xdg).expect("moved");
    assert!(!file.exists(), "the entry left the directory");
    assert_eq!(
        std::fs::read_to_string(&moved.to).expect("payload"),
        "hello"
    );
    assert_eq!(moved.to, trash.files().join("notes.txt"));

    let info =
        std::fs::read_to_string(xdg.data.join("Trash/info/notes.txt.trashinfo")).expect("info");
    assert!(info.starts_with("[Trash Info]\n"), "{info}");
    assert!(
        info.contains(&format!("Path={}", file.display())),
        "the record says where it came from: {info}"
    );
    assert!(
        info.contains("DeletionDate=") && info.ends_with('\n'),
        "the record says when: {info}"
    );
}

#[test]
fn a_directory_moves_whole() {
    let (_temp, xdg, trash) = fixture();
    let dir = xdg.home.join("work/project");
    std::fs::create_dir_all(dir.join("src")).expect("mkdir");
    std::fs::write(dir.join("src/main.rs"), b"fn main() {}").expect("write");

    let moved = trash.send(&dir, &xdg).expect("moved");
    assert!(!dir.exists());
    assert!(
        moved.to.join("src/main.rs").exists(),
        "the subtree came along"
    );
}

#[test]
fn a_name_already_in_the_trash_gets_a_suffix() {
    let (_temp, xdg, trash) = fixture();
    let first = xdg.home.join("work/collision");
    std::fs::write(&first, b"one").expect("write");
    trash.send(&first, &xdg).expect("first");

    let second = xdg.home.join("work/collision");
    std::fs::write(&second, b"two").expect("write");
    let moved = trash.send(&second, &xdg).expect("second");

    assert_eq!(moved.to, trash.files().join("collision.1"));
    assert_eq!(std::fs::read_to_string(&moved.to).expect("payload"), "two");
    assert!(
        xdg.data.join("Trash/info/collision.1.trashinfo").exists(),
        "the record follows the payload's name"
    );
}

#[test]
fn a_dangling_link_in_the_trash_still_occupies_its_name() {
    let (_temp, xdg, trash) = fixture();
    // A link that points nowhere is invisible to `exists()`, but the name is
    // still taken: renaming onto it would replace the entry instead of
    // placing the payload beside it.
    std::os::unix::fs::symlink(xdg.home.join("gone"), trash.files().join("notes.txt"))
        .expect("link");
    let file = xdg.home.join("work/notes.txt");
    std::fs::write(&file, b"body").expect("write");

    let moved = trash.send(&file, &xdg).expect("moved");
    assert_eq!(moved.to, trash.files().join("notes.txt.1"));
    assert_eq!(std::fs::read_to_string(&moved.to).expect("payload"), "body");
    assert!(
        std::fs::symlink_metadata(trash.files().join("notes.txt"))
            .expect("link")
            .is_symlink(),
        "the dangling link was left where it was"
    );
}

#[test]
fn a_symlink_moves_as_a_link_and_its_target_survives() {
    use std::os::unix::fs::MetadataExt;
    let (_temp, xdg, trash) = fixture();
    let target = xdg.home.join("work/target.txt");
    std::fs::write(&target, b"precious").expect("write");
    let before = std::fs::metadata(&target).expect("meta").ino();
    let link = xdg.home.join("work/link.txt");
    std::os::unix::fs::symlink(&target, &link).expect("link");

    let moved = trash.send(&link, &xdg).expect("moved");
    assert!(
        std::fs::symlink_metadata(&moved.to)
            .expect("meta")
            .is_symlink(),
        "the entry in the trash is still a link"
    );
    assert_eq!(
        std::fs::metadata(&target).expect("meta").ino(),
        before,
        "the target is untouched"
    );
    assert_eq!(std::fs::read(&target).expect("read"), b"precious");
}

#[test]
fn protected_and_identity_paths_are_refused_before_any_move() {
    let (_temp, xdg, _) = fixture();
    let identity = xdg.home.join(".ssh");
    std::fs::create_dir_all(&identity).expect("mkdir");
    assert!(matches!(guard(&identity, &xdg), Err(Refusal::Identity(_)),));
    assert!(matches!(
        guard(Path::new("/etc/passwd"), &xdg),
        Err(Refusal::Protected(_))
    ));
    assert_eq!(guard(Path::new("/"), &xdg), Err(Refusal::Root));
    assert_eq!(
        guard(&xdg.home.join("work/../../etc"), &xdg),
        Err(Refusal::Traversal)
    );
    assert_eq!(
        guard(&xdg.data.join("Trash/files/x"), &xdg),
        Err(Refusal::TheTrashItself)
    );
    assert!(identity.exists(), "a refused path is never moved");
}

#[test]
fn a_symlinked_ancestor_refuses_rather_than_redirecting() {
    let (_temp, xdg, trash) = fixture();
    let real = xdg.home.join("real");
    std::fs::create_dir_all(&real).expect("mkdir");
    std::fs::write(real.join("file"), b"body").expect("write");
    let linkdir = xdg.home.join("work/linkdir");
    std::os::unix::fs::symlink(&real, &linkdir).expect("link");

    let error = trash
        .send(&linkdir.join("file"), &xdg)
        .expect_err("a link above the entry is a refusal");
    assert_eq!(error, Refusal::SymlinkAncestor);
    assert!(real.join("file").exists(), "nothing moved");
    assert_eq!(
        record_count(&xdg),
        0,
        "a refusal before the move leaves no restore record"
    );
}

fn record_count(xdg: &Xdg) -> usize {
    std::fs::read_dir(xdg.data.join("Trash/info"))
        .expect("info")
        .count()
}

/// A mount table that says the home trash and `mnt/data` are separate mounts.
///
/// The test process cannot assume a second filesystem, so the table is the
/// only part that lies: the paths are real, the move is real, and the
/// selection sees two different mount points.
fn two_mounts(root: &Path) -> MountTable {
    let text = format!(
        "1 0 0:1 / {} rw - ext4 /dev/home rw\n\
         2 1 0:2 / {} rw - ext4 /dev/data rw\n",
        root.display(),
        root.join("mnt/data").display()
    );
    MountTable::parse(&text)
}

fn other_mount(root: &Path) -> PathBuf {
    let mount = root.join("mnt/data");
    std::fs::create_dir_all(&mount).expect("mount point");
    mount
}

#[test]
fn an_entry_on_another_mount_lands_in_that_mounts_trash() {
    let (temp, xdg, trash) = fixture();
    let root = temp.path().canonicalize().expect("root");
    let mount = other_mount(&root);
    let shared = mount.join(".Trash");
    std::fs::DirBuilder::new()
        .mode(0o1777)
        .create(&shared)
        .expect("shared trash");
    let uid = sys::euid();
    let file = mount.join("notes.txt");
    std::fs::write(&file, b"hello").expect("write");

    let moved = trash
        .send_within(&file, &xdg, &two_mounts(&root), uid)
        .expect("moved into the top directory trash");

    assert!(!file.exists(), "the entry left its directory");
    assert_eq!(
        moved.to,
        shared.join(uid.to_string()).join("files/notes.txt")
    );
    assert_eq!(std::fs::read(&moved.to).expect("payload"), b"hello");

    let record = std::fs::read_to_string(
        shared
            .join(uid.to_string())
            .join("info/notes.txt.trashinfo"),
    )
    .expect("record");
    assert!(
        record.contains(&format!("Path={}", file.display())),
        "the record names the original path, so the desktop can restore it: {record}"
    );

    let mine = std::fs::metadata(shared.join(uid.to_string())).expect("meta");
    assert_eq!(mine.mode() & 0o777, 0o700, "only the owner may read it");
    assert_eq!(
        record_count(&xdg),
        0,
        "the home trash is not used for another mount"
    );
}

#[test]
fn a_mount_without_a_trash_directory_refuses_and_names_the_one_to_create() {
    let (temp, xdg, trash) = fixture();
    let root = temp.path().canonicalize().expect("root");
    let mount = other_mount(&root);
    let uid = sys::euid();
    let file = mount.join("notes.txt");
    std::fs::write(&file, b"hello").expect("write");

    let refusal = trash
        .send_within(&file, &xdg, &two_mounts(&root), uid)
        .expect_err("no trash on that mount");
    assert!(
        matches!(refusal, Refusal::NoTopdirTrash { .. }),
        "{refusal:?}"
    );
    let message = refusal.to_string();
    assert!(
        message.contains(&mount.join(format!(".Trash-{uid}")).display().to_string()),
        "the refusal must name the directory that would fix it: {message}"
    );
    assert!(file.exists(), "a refused move leaves the entry alone");
    assert_eq!(record_count(&xdg), 0, "and writes no record anywhere");
}

#[test]
fn an_administrators_private_trash_directory_is_used() {
    let (temp, xdg, trash) = fixture();
    let root = temp.path().canonicalize().expect("root");
    let mount = other_mount(&root);
    let uid = sys::euid();
    let private = mount.join(format!(".Trash-{uid}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&private)
        .expect("private trash");
    let file = mount.join("notes.txt");
    std::fs::write(&file, b"hello").expect("write");

    let moved = trash
        .send_within(&file, &xdg, &two_mounts(&root), uid)
        .expect("moved");
    assert_eq!(moved.to, private.join("files/notes.txt"));
    assert!(
        std::fs::read_to_string(private.join("info/notes.txt.trashinfo"))
            .expect("record")
            .contains("[Trash Info]")
    );
}

#[test]
fn a_shared_trash_without_the_sticky_bit_is_refused() {
    let (temp, xdg, trash) = fixture();
    let root = temp.path().canonicalize().expect("root");
    let mount = other_mount(&root);
    let shared = mount.join(".Trash");
    std::fs::DirBuilder::new()
        .mode(0o777)
        .create(&shared)
        .expect("shared trash");
    let file = mount.join("notes.txt");
    std::fs::write(&file, b"hello").expect("write");

    let refusal = trash
        .send_within(&file, &xdg, &two_mounts(&root), sys::euid())
        .expect_err("not sticky");
    assert!(
        refusal.to_string().contains("sticky bit"),
        "the refusal says which rule stopped it: {refusal}"
    );
    assert!(file.exists(), "nothing moved");
    assert!(
        !shared.join(sys::euid().to_string()).exists(),
        "and no directory was created inside it"
    );
}

#[test]
fn a_shared_trash_directory_owned_by_another_user_is_refused() {
    let (temp, xdg, trash) = fixture();
    let root = temp.path().canonicalize().expect("root");
    let mount = other_mount(&root);
    let shared = mount.join(".Trash");
    std::fs::DirBuilder::new()
        .mode(0o1777)
        .create(&shared)
        .expect("shared trash");
    // The test process owns this directory, and the move claims a different
    // user id: the ownership check has to notice, which is the case a real
    // second user would create.
    let stranger = sys::euid() + 1;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(shared.join(stranger.to_string()))
        .expect("dir");
    let file = mount.join("notes.txt");
    std::fs::write(&file, b"hello").expect("write");

    let refusal = trash
        .send_within(&file, &xdg, &two_mounts(&root), stranger)
        .expect_err("not ours");
    assert!(
        matches!(refusal, Refusal::Permission(_)),
        "the owner check refuses rather than moving into it: {refusal:?}"
    );
    assert!(file.exists(), "nothing moved");
}

#[test]
fn a_symlinked_trash_directory_is_refused_rather_than_followed() {
    let (temp, xdg, trash) = fixture();
    let root = temp.path().canonicalize().expect("root");
    let mount = other_mount(&root);
    let real = mount.join("elsewhere");
    std::fs::create_dir_all(&real).expect("mkdir");
    std::os::unix::fs::symlink(&real, mount.join(".Trash")).expect("link");
    let file = mount.join("notes.txt");
    std::fs::write(&file, b"hello").expect("write");

    let refusal = trash
        .send_within(&file, &xdg, &two_mounts(&root), sys::euid())
        .expect_err("link");
    assert!(
        refusal.to_string().contains("symbolic link"),
        "the refusal names the link: {refusal}"
    );
    assert!(file.exists(), "nothing moved");
    assert_eq!(
        std::fs::read_dir(&real).expect("dir").count(),
        0,
        "nothing was created on the other side of the link"
    );
}

#[test]
fn a_path_inside_a_trash_directory_is_never_trashed_again() {
    let (temp, xdg, _) = fixture();
    let inside = temp.path().join(".Trash-1000/files/notes");
    assert_eq!(
        guard(&inside, &xdg),
        Err(Refusal::TheTrashItself),
        "a trashed payload is refused by name, without a mount table"
    );
    assert_eq!(
        guard(&temp.path().join(".Trash/1000/files/notes"), &xdg),
        Err(Refusal::TheTrashItself)
    );
    assert!(
        guard(&temp.path().join(".Trash-can/notes"), &xdg).is_ok(),
        "a directory that only looks similar is not a trash"
    );
}

#[test]
fn a_missing_entry_is_gone_not_an_empty_trash_entry() {
    let (_temp, xdg, trash) = fixture();
    let ghost = xdg.home.join("work/ghost");
    let error = trash.send(&ghost, &xdg).expect_err("missing");
    assert!(
        matches!(error, Refusal::Gone | Refusal::Other(_)),
        "{error:?}"
    );
    let info_entries = std::fs::read_dir(xdg.data.join("Trash/info"))
        .expect("info")
        .count();
    assert_eq!(info_entries, 0, "a failed move leaves no restore record");
}

#[test]
fn encoding_escapes_everything_but_unreserved_bytes_and_slashes() {
    assert_eq!(
        encode_path(Path::new("/home/u/my file (1).txt")),
        "/home/u/my%20file%20%281%29.txt"
    );
    assert_eq!(encode_path(Path::new("/home/u/café")), "/home/u/caf%C3%A9");
    assert_eq!(
        encode_path(Path::new("/home/u/a-b_c.d~e")),
        "/home/u/a-b_c.d~e"
    );
}

#[test]
fn the_local_timestamp_has_the_shape_the_spec_wants() {
    let stamp = sys::local_timestamp();
    assert_eq!(stamp.len(), 19, "{stamp}");
    assert_eq!(stamp.as_bytes()[4], b'-');
    assert_eq!(stamp.as_bytes()[7], b'-');
    assert_eq!(stamp.as_bytes()[10], b'T');
    assert_eq!(stamp.as_bytes()[13], b':');
    assert_eq!(stamp.as_bytes()[16], b':');
    assert!(stamp[0..4].parse::<i32>().expect("year") >= 2024);
}
