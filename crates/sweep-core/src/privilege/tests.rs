use super::*;
use crate::probe::{OpenInodes, RealProbe};
use crate::validate::Owner;
use std::os::unix::fs::MetadataExt;

fn fixture(files: &[&str]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("tempdir");
    for relative in files {
        let path = temp.path().join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, "body").expect("write");
    }
    temp
}

fn item(rule: &str, path: &Path) -> Item {
    let meta = std::fs::symlink_metadata(path).expect("stat");
    Item {
        rule: rule.to_string(),
        path_hex: hex(path.as_os_str().as_encoded_bytes()),
        dev: meta.dev(),
        ino: meta.ino(),
        is_dir: meta.is_dir(),
        bytes: meta.blocks() * 512,
    }
}

fn request(items: Vec<Item>) -> Request {
    Request {
        cmd: "clean".to_string(),
        session: "clean-test".to_string(),
        items,
    }
}

/// A one-rule catalog, compiled the way a pack compiles one.
///
/// The child needs the rule itself, not just its id: the selection is
/// re-derived from the rule, and an id alone cannot say which files it names.
fn catalog(rule: &str, root: &Path) -> Vec<Rule> {
    let body = format!(
        r#"
[[rule]]
id = "{rule}"
section = "system"
kind = "dir-sweep"
root = "{}"
evidence = "fixture"
privilege = "root"
recoverable = true
"#,
        root.display()
    );
    let xdg = synthetic_xdg().expect("synthetic home");
    RuleSet::from_sources(&[Source::new("fixture", body)], &xdg)
        .expect("the fixture rule compiles")
        .rules()
        .to_vec()
}

fn run(request: &Request, roots: &[AllowedRoot], rules: &[Rule]) -> Reply {
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    apply_with(request, &probe, roots, rules).expect("the request itself is valid")
}

#[test]
fn the_allowlist_is_literal_and_expects_root_ownership() {
    let roots = system_roots();
    assert!(!roots.is_empty(), "the system pack has deleting rules");
    for root in &roots {
        assert_eq!(root.owner, Owner::Root, "{:?}", root.path);
        assert!(
            root.path.is_absolute() && !root.path.to_string_lossy().contains('{'),
            "a literal absolute root only: {:?}",
            root.path
        );
    }
    let ids = system_rule_ids();
    assert!(
        ids.iter().all(|id| id.starts_with("system.")),
        "the child accepts system rules only: {ids:?}"
    );
}

#[test]
fn a_path_outside_the_allowlist_is_refused_by_the_child() {
    let temp = fixture(&["root/keep", "elsewhere/complained"]);
    let root = temp.path().join("root");
    let outside = temp.path().join("elsewhere/complained");
    let reply = run(
        &request(vec![item("system.test", &outside)]),
        &[AllowedRoot::new(&root).owned_by_root()],
        &catalog("system.test", &root),
    );
    assert_eq!(reply.results.len(), 1);
    assert_eq!(reply.results[0].action, Action::Skipped);
    assert_eq!(
        reply.results[0].code.as_deref(),
        Some("not_in_allowed_root")
    );
    assert!(outside.exists(), "a refused item is still there");
}

#[test]
fn a_path_inside_the_root_that_the_rule_does_not_name_is_refused() {
    // The confused-deputy case this check exists for. `/var/log` is a rule
    // root and `wtmp` is inside it; only the pattern knows which files the
    // rule meant. A parent that sent `wtmp` - or a rule whose parent-side
    // filtering was wrong - must not be able to delete it through the child.
    use std::fs::{File, FileTimes};
    use std::time::{Duration, SystemTime};

    let temp = fixture(&["root/boot.log.1", "root/wtmp"]);
    let root = temp.path().join("root");
    let when = SystemTime::now() - Duration::from_secs(30 * 86_400);
    for name in ["boot.log.1", "wtmp"] {
        File::open(root.join(name))
            .expect("open")
            .set_times(FileTimes::new().set_modified(when))
            .expect("set mtime");
    }

    let body = format!(
        r#"
[[rule]]
id = "system.test.log"
section = "system"
kind = "file-pattern"
root = "{}"
evidence = "fixture"
privilege = "root"
pattern = "*.log.*"
keep_days = 7
"#,
        root.display()
    );
    let xdg = synthetic_xdg().expect("synthetic home");
    let rules = RuleSet::from_sources(&[Source::new("fixture", body)], &xdg)
        .expect("the fixture rule compiles")
        .rules()
        .to_vec();

    // `AllowedRoot::new` rather than `owned_by_root`: this test has to reach
    // the selection gate, and the ownership check would refuse first.
    let reply = run(
        &request(vec![
            item("system.test.log", &root.join("boot.log.1")),
            item("system.test.log", &root.join("wtmp")),
        ]),
        &[AllowedRoot::new(&root)],
        &rules,
    );

    // The reply lists refusals first and funnel outcomes second, so match on
    // the path rather than the position.
    assert_eq!(reply.results.len(), 2);
    let result_for = |name: &str| {
        reply
            .results
            .iter()
            .find(|result| result.path.ends_with(name))
            .unwrap_or_else(|| panic!("no result for {name}: {:?}", reply.results))
    };
    assert_eq!(result_for("boot.log.1").action, Action::Removed);
    assert!(
        !root.join("boot.log.1").exists(),
        "the positive control: the rule's own pattern is removed"
    );
    assert_eq!(result_for("wtmp").action, Action::Skipped);
    assert_eq!(result_for("wtmp").code.as_deref(), Some("not_selected"));
    assert!(
        root.join("wtmp").exists(),
        "a path the rule never selected survives the child"
    );
}

#[test]
fn a_rule_the_child_does_not_know_refuses_the_whole_request() {
    let temp = fixture(&["root/victim"]);
    let root = temp.path().join("root");
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    let error = apply_with(
        &request(vec![item("user.made.up", &temp.path().join("root/victim"))]),
        &probe,
        &[AllowedRoot::new(&root).owned_by_root()],
        &catalog("system.test", &root),
    )
    .expect_err("an invented rule id is not a request to honour");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn a_plan_that_went_stale_is_skipped_instead_of_removed() {
    let temp = fixture(&["root/victim"]);
    let root = temp.path().join("root");
    let victim = temp.path().join("root/victim");
    let mut stale = item("system.test", &victim);
    stale.ino += 1;

    let reply = run(
        &request(vec![stale]),
        &[AllowedRoot::new(&root).owned_by_root()],
        &catalog("system.test", &root),
    );
    assert_eq!(reply.results[0].code.as_deref(), Some("race_changed"));
    assert!(victim.exists(), "the replacement is not what was planned");
}

#[test]
fn a_leaf_symlink_is_never_removed_by_the_child() {
    let temp = fixture(&["root/real"]);
    let root = temp.path().join("root");
    let link = temp.path().join("root/link");
    std::os::unix::fs::symlink(temp.path().join("root/real"), &link).expect("symlink");

    let reply = run(
        &request(vec![item("system.test", &link)]),
        &[AllowedRoot::new(&root).owned_by_root()],
        &catalog("system.test", &root),
    );
    assert_eq!(reply.results[0].code.as_deref(), Some("leaf_symlink"));
    assert!(link.symlink_metadata().is_ok());
}

#[test]
fn a_root_root_refuses_a_file_owned_by_the_calling_user() {
    // Every file this test can create belongs to the test's uid, and a
    // system root demands uid 0. The refusal is the ownership pin doing its
    // job: "the parent said root owns this" is re-decided here.
    let temp = fixture(&["root/victim"]);
    let root = temp.path().join("root");
    let victim = temp.path().join("root/victim");
    let reply = run(
        &request(vec![item("system.test", &victim)]),
        &[AllowedRoot::new(&root).owned_by_root()],
        &catalog("system.test", &root),
    );
    assert_eq!(reply.results[0].code.as_deref(), Some("foreign_owner"));
    assert!(victim.exists());
}

#[test]
fn hex_round_trips_a_path_that_is_not_text() {
    use std::ffi::OsString;
    let raw = b"/var/cache/\xff\xfe";
    let encoded = hex(raw);
    let decoded = decode_path(&encoded).expect("decodes");
    assert_eq!(decoded, PathBuf::from(OsString::from_vec(raw.to_vec())));
    assert!(decode_path("abc").is_none(), "odd length");
    assert!(decode_path("zz").is_none(), "not hex");
}

#[test]
fn the_child_argv_contains_no_shell() {
    let elevator = SystemElevator {
        program: PathBuf::from("/usr/bin/run0"),
    };
    let argv = elevator.argv().expect("current_exe");
    assert_eq!(argv.len(), 4, "{argv:?}");
    assert_eq!(argv[0], "/usr/bin/run0");
    assert_eq!(argv[1], "--");
    assert_eq!(argv[3], CHILD_COMMAND);
    assert!(
        argv.iter()
            .all(|arg| !arg.to_string_lossy().contains("sh -c")),
        "nothing is handed to a shell: {argv:?}"
    );
}

#[test]
fn a_request_is_built_only_from_items_that_need_root() {
    let temp = fixture(&["root/one", "home/two"]);
    let root = temp.path().join("root");
    let xdg = Xdg::resolve(|key| match key {
        "HOME" => Some(temp.path().join("home").into_os_string()),
        _ => None,
    })
    .expect("home");
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    let mounts = crate::fs_facts::MountTable::load().expect("mounts");
    let allowed = [
        AllowedRoot::new(&root),
        AllowedRoot::new(temp.path().join("home")),
    ];
    let ctx = ValidateCtx {
        xdg: &xdg,
        probe: &probe,
        allowed: &allowed,
        policy: Policy::default(),
    };
    let mut plan = Plan::new();
    let privileged = RuleId::new("system.test").expect("id");
    let ordinary = RuleId::new("dev.test").expect("id");
    plan.push(&temp.path().join("root/one"), &privileged, &ctx)
        .expect("root rule plans");
    plan.push(&temp.path().join("home/two"), &ordinary, &ctx)
        .expect("user rule plans");
    plan.finish();

    let request = request_from(
        &plan,
        |rule| rule == privileged.as_str(),
        "clean",
        "clean-1",
    )
    .expect("one item needs root");
    assert_eq!(request.items.len(), 1);
    assert_eq!(request.items[0].rule, "system.test");
    assert_eq!(request.session, "clean-1");
    assert!(
        request_from(&plan, |_| false, "clean", "clean-1").is_none(),
        "nothing to elevate means no request"
    );
    let _ = mounts;
}

/// A stand-in for run0/sudo: reads the request from stdin into a file and
/// writes a canned reply, so the transport can be tested without a password.
///
/// Written to a temporary name and renamed into place: exec'ing a file that
/// the same process has just written can fail with `ETXTBSY`, and the rename
/// makes the executable inode one nobody has open for writing.
fn shim(dir: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let staged = dir.join("shim.tmp");
    let path = dir.join("shim");
    std::fs::write(&staged, body).expect("write the shim");
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
        .expect("make it executable");
    std::fs::rename(&staged, &path).expect("install the shim");
    path
}

#[test]
fn the_elevator_sends_the_request_on_stdin_and_parses_one_line_per_item() {
    let temp = fixture(&[]);
    let captured = temp.path().join("request.json");
    let program = shim(
        temp.path(),
        &format!(
            "#!/bin/sh\ncat > '{}'\nprintf '%s\\n' '{}'\n",
            captured.display(),
            r#"{"rule":"system.man.cache","path":"/var/cache/man/x","path_hex":"2f78","action":"REMOVED","bytes":4096}"#
        ),
    );
    let elevator = SystemElevator { program };

    let request = request(vec![Item {
        rule: "system.man.cache".to_string(),
        path_hex: hex(b"/var/cache/man/x"),
        dev: 1,
        ino: 2,
        is_dir: false,
        bytes: 4096,
    }]);
    let reply = elevator.run(&request).expect("the shim answers");

    assert_eq!(reply.results.len(), 1);
    assert_eq!(reply.results[0].action, Action::Removed);
    assert_eq!(reply.removed(), 1);
    assert_eq!(reply.bytes(), 4096);

    // The request must arrive as the serialised `Request`, not as shell
    // text: the shim receives it on stdin, and every argument after the
    // program name is fixed by `argv()`.
    let sent: Request =
        serde_json::from_str(&std::fs::read_to_string(&captured).expect("captured request"))
            .expect("the shim receives one JSON document");
    assert_eq!(sent.session, "clean-test");
    assert_eq!(sent.items.len(), 1);
    assert_eq!(sent.items[0].path_hex, hex(b"/var/cache/man/x"));
}

#[test]
fn a_child_that_exits_nonzero_is_an_error_not_a_partial_success() {
    let temp = fixture(&[]);
    let program = shim(temp.path(), "#!/bin/sh\ncat >/dev/null\nexit 3\n");
    let elevator = SystemElevator { program };
    let error = elevator
        .run(&request(Vec::new()))
        .expect_err("a nonzero status means nothing was applied");
    assert!(
        error.to_string().contains("exited"),
        "the error must say the child did not finish: {error}"
    );
}

#[test]
fn a_reply_that_is_not_one_json_object_per_line_is_refused() {
    let temp = fixture(&[]);
    let program = shim(
        temp.path(),
        "#!/bin/sh\ncat >/dev/null\nprintf 'not json\\n'\n",
    );
    let elevator = SystemElevator { program };
    assert!(
        elevator.run(&request(Vec::new())).is_err(),
        "a reply the parent cannot parse must not be read as \"nothing happened\""
    );
}
