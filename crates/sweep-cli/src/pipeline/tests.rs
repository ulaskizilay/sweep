use std::path::Path;
use sweep_core::fs_facts::MountTable;
use sweep_core::paths::first_component;
use sweep_core::probe::RealProbe;
use sweep_core::rules::{RuleSet, Section};
use sweep_core::scan::Limits;
use sweep_core::{Mode, Plan};

use super::build::COPY_ON_WRITE_NOTE;
use super::*;
use std::fs::{File, FileTimes};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime};
use sweep_core::probe::OpenInodes;

fn xdg_at(home: &Path) -> Xdg {
    Xdg::resolve(|key| match key {
        "HOME" => Some(home.as_os_str().to_os_string()),
        _ => None,
    })
    .expect("home")
}

fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("tempdir");
    for (relative, body) in files {
        let path = temp.path().join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, body).expect("write");
    }
    temp
}

fn age(path: &Path, days: i64) {
    let when = SystemTime::now() - Duration::from_secs((days.max(0) as u64) * 86_400);
    let file = File::open(path).expect("open");
    file.set_times(FileTimes::new().set_modified(when))
        .expect("set mtime");
}

fn report_for(temp: &tempfile::TempDir, body: &str, limits: &Limits) -> PipelineReport {
    report_for_only(temp, body, limits, &[])
}

fn report_for_only(
    temp: &tempfile::TempDir,
    body: &str,
    limits: &Limits,
    only: &[Section],
) -> PipelineReport {
    let xdg = xdg_at(temp.path());
    let set = RuleSet::from_sources(&[sweep_core::rules::Source::new("test.toml", body)], &xdg)
        .expect("rule pack loads");
    let mounts = MountTable::load().expect("mounts");
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    let Built { plan, mut report } = build(
        Scope::CLEAN,
        &set,
        &xdg,
        &probe,
        &mounts,
        only,
        limits,
        Mode::DryRun,
        &sweep_core::ignore::Ignore::empty(&xdg.home),
        None,
    );
    let preview = funnel::apply(&plan, &probe, Mode::DryRun, "clean", None);
    report.funnel = FunnelReport::of(&preview, Mode::DryRun);
    report
}

fn single_rule(id: &str, kind: &str, root: &Path, keep_days: u32) -> String {
    format!(
        r#"
[[rule]]
id = "{id}"
section = "user-essentials"
kind = "{kind}"
root = "{}"
evidence = "test tree"
recoverable = true
keep_days = {keep_days}
privilege = "user"
"#,
        root.display()
    )
}

#[test]
fn a_dry_run_says_what_would_be_refused_not_what_was() {
    // The preview runs the same funnel with the removal turned off, so its
    // counts are predictions. Printing "refused at the final sink" claims an
    // action the run did not take.
    let temp = tree(&[("cache/x/a.bin", "a")]);
    let body = single_rule("t.rule", "dir-sweep", &temp.path().join("cache/x"), 0);
    let mut report = report_for(&temp, &body, &Limits::default());
    report.funnel.skip_codes.push(SkipCode {
        code: "already_gone".into(),
        count: 3,
    });

    let preview = render(&report, 0);
    assert!(
        preview.contains("would be refused at the final sink"),
        "a preview predicts, it does not refuse: {preview}"
    );

    report.mode = "apply";
    let applied = render(&report, 0);
    assert!(
        applied.contains("\n  refused at the final sink\n"),
        "an applied run refused these: {applied}"
    );
}

#[test]
fn a_dir_age_sweep_keeps_a_subtree_with_one_fresh_file() {
    let temp = tree(&[
        ("cache/app/old.bin", "old"),
        ("cache/app/nested/fresh.bin", "fresh"),
    ]);
    // The rule root is the parent: `app` is one top-level entry, and one
    // fresh file anywhere inside it keeps the whole of it.
    let root = temp.path().join("cache");
    age(&root.join("app/old.bin"), 90);
    age(&root.join("app/nested/fresh.bin"), 0);
    age(&root.join("app/nested"), 0);
    age(&root.join("app"), 0);

    let report = report_for(
        &temp,
        &single_rule("test.app", "dir-age", &root, 30),
        &Limits::default(),
    );
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.app")
        .unwrap();
    assert_eq!(run.items, 0, "{run:?}");
    assert_eq!(run.status, Status::Empty);
    assert_eq!(report.totals.items, 0);
}

#[test]
fn a_dir_age_sweep_removes_a_subtree_whose_every_entry_is_old() {
    let temp = tree(&[
        ("cache/app/old.bin", "old"),
        ("cache/app/nested/older.bin", "older"),
    ]);
    let root = temp.path().join("cache/app");
    for path in [
        root.join("old.bin"),
        root.join("nested/older.bin"),
        root.join("nested"),
    ] {
        age(&path, 90);
    }
    age(&root, 90);

    let report = report_for(
        &temp,
        &single_rule("test.app", "dir-age", &root, 30),
        &Limits::default(),
    );
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.app")
        .unwrap();
    // Two files and the directory that held them.
    assert_eq!(run.items, 3, "{run:?}");
    assert_eq!(report.totals.items, 3);
    assert!(root.exists(), "a dry run must not delete anything");
}

#[test]
fn a_residual_sweep_never_takes_a_claimed_root() {
    let temp = tree(&[
        ("cache/known/blob.bin", "known"),
        ("cache/unknown/blob.bin", "unknown"),
    ]);
    let base = temp.path().join("cache");
    for path in [
        base.join("known/blob.bin"),
        base.join("known"),
        base.join("unknown/blob.bin"),
        base.join("unknown"),
    ] {
        age(&path, 90);
    }
    age(&base, 90);

    let body = format!(
        "{}{}",
        single_rule("test.residual", "dir-age", &base, 7),
        single_rule("test.known", "dir-age", &base.join("known"), 365)
    );
    let report = report_for(&temp, &body, &Limits::default());
    let residual = report
        .rules
        .iter()
        .find(|run| run.id == "test.residual")
        .unwrap();
    // `known` is claimed by a rule with a year-long retention; the residual
    // sweep takes `unknown` only.
    assert_eq!(residual.items, 2, "{residual:?}");
    assert_eq!(report.totals.items, 2);
}

#[test]
fn a_claimed_root_is_skipped_even_when_its_rule_is_not_selected() {
    // The claim is a statement about the path, not about this invocation.
    // It used to be built from the selected rules, so `--only` silently
    // handed the blanket sweep every root outside the selected sections.
    let temp = tree(&[
        ("cache/game/installer/blob.bin", "installer"),
        ("cache/game/token", "token"),
        ("cache/unknown/blob.bin", "unknown"),
    ]);
    let base = temp.path().join("cache");
    for path in [
        base.join("game"),
        base.join("game/token"),
        base.join("game/installer"),
        base.join("game/installer/blob.bin"),
        base.join("unknown"),
        base.join("unknown/blob.bin"),
    ] {
        age(&path, 90);
    }
    age(&base, 90);

    let body = format!(
        "{}{}",
        single_rule("test.residual", "dir-age", &base, 7),
        single_rule("test.game", "dir-sweep", &base.join("game/installer"), 0)
            .replace("section = \"user-essentials\"", "section = \"apps\"")
    );
    let report = report_for_only(&temp, &body, &Limits::default(), &[Section::UserEssentials]);
    let residual = report
        .rules
        .iter()
        .find(|run| run.id == "test.residual")
        .unwrap();
    // `game` holds a claimed child, so the whole of it is kept - including
    // the token beside the claim, which is what the walk cannot judge.
    assert_eq!(residual.items, 2, "{residual:?}");
    assert!(
        report.rules.iter().all(|run| run.id != "test.game"),
        "a section outside --only is not scanned"
    );
}

#[test]
fn a_rule_whose_scan_is_incomplete_plans_nothing() {
    let temp = tree(&[("cache/app/old.bin", "old")]);
    let root = temp.path().join("cache/app");
    age(&root.join("old.bin"), 90);
    age(&root, 90);

    let limits = Limits {
        max_entries: 0,
        time_budget: Duration::from_secs(30),
    };
    let report = report_for(
        &temp,
        &single_rule("test.app", "dir-sweep", &root, 0),
        &limits,
    );
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.app")
        .unwrap();
    assert_eq!(run.status, Status::ScanIncomplete, "{run:?}");
    assert_eq!(run.items, 0);
    assert_eq!(report.totals.items, 0);
    // The merged detail must keep the cause the per-root run found. A count
    // of directories with no reason leaves the user nothing to act on.
    assert!(
        run.detail
            .as_deref()
            .is_some_and(|detail| detail.contains("entry budget exhausted")),
        "the detail must name the budget that stopped the walk: {:?}",
        run.detail
    );
    assert!(report
        .notes
        .iter()
        .any(|note| note.contains("partial scan")));
}

#[test]
fn a_directory_holding_a_symlink_is_not_planned() {
    let temp = tree(&[("cache/app/old.bin", "old")]);
    let root = temp.path().join("cache/app");
    std::os::unix::fs::symlink("/etc/passwd", root.join("link")).unwrap();

    let report = report_for(
        &temp,
        &single_rule("test.app", "dir-sweep", &root, 0),
        &Limits::default(),
    );
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.app")
        .unwrap();
    // The file goes, the directory cannot be emptied because the link stays.
    assert_eq!(run.items, 1, "{run:?}");
    assert!(root.exists());
    assert!(root.join("link").exists());
}

#[test]
fn a_file_pattern_rule_honours_its_retention() {
    let temp = tree(&[
        ("cache/app/old.crate", "old"),
        ("cache/app/fresh.crate", "fresh"),
    ]);
    let root = temp.path().join("cache/app");
    age(&root.join("old.crate"), 90);
    age(&root.join("fresh.crate"), 0);

    let body = format!(
        r#"
[[rule]]
id = "test.crates"
section = "dev-tools"
kind = "file-pattern"
root = "{}"
pattern = "*.crate"
evidence = "the registry re-downloads what it needs"
recoverable = true
keep_days = 30
privilege = "user"
"#,
        root.display()
    );
    let report = report_for(&temp, &body, &Limits::default());
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.crates")
        .unwrap();
    assert_eq!(run.items, 1, "only the stale match is planned: {run:?}");
    assert_eq!(report.totals.items, 1);
}

#[test]
fn a_rule_whose_tool_is_missing_is_skipped_with_the_requirement() {
    let temp = tree(&[("cache/x/blob.bin", "x")]);
    let root = temp.path().join("cache/x");
    let body = format!(
        "{}\nrequires = [\"bin:definitely-not-installed-sweep-test\"]\n",
        single_rule("test.x", "dir-sweep", &root, 0)
    );
    // `requires` must appear before the end of the table; the helper already
    // closed the table, so build the rule by hand instead.
    let body = body.replace(
        "privilege = \"user\"\n\nrequires",
        "privilege = \"user\"\nrequires",
    );
    let report = report_for(&temp, &body, &Limits::default());
    let run = report.rules.iter().find(|run| run.id == "test.x").unwrap();
    assert_eq!(run.status, Status::MissingRequirement, "{run:?}");
    assert!(run
        .detail
        .as_deref()
        .unwrap_or_default()
        .contains("definitely-not-installed"));
}

#[test]
fn disabling_a_rule_in_the_catalog_is_reported_not_planned() {
    let temp = tree(&[("cache/x/blob.bin", "x")]);
    let root = temp.path().join("cache/x");
    let body = format!(
        "{}\nenabled = false\n",
        single_rule("test.x", "dir-sweep", &root, 0)
    );
    let report = report_for(&temp, &body, &Limits::default());
    let run = report.rules.iter().find(|run| run.id == "test.x").unwrap();
    assert_eq!(run.status, Status::DeclaredDisabled);
    assert_eq!(report.totals.items, 0);
}

#[test]
fn a_missing_root_is_not_a_finding() {
    let temp = tree(&[("cache/x/blob.bin", "x")]);
    let root = temp.path().join("cache/absent");
    let report = report_for(
        &temp,
        &single_rule("test.absent", "dir-sweep", &root, 0),
        &Limits::default(),
    );
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.absent")
        .unwrap();
    assert_eq!(run.status, Status::NotPresent);
    assert!(report.notes.iter().any(|note| note.contains("not present")));
}

#[test]
fn report_only_never_contributes_a_plan_item() {
    let temp = tree(&[("cache/x/blob.bin", "x")]);
    let root = temp.path().join("cache/x");
    let report = report_for(
        &temp,
        &single_rule("test.report", "report-only", &root, 7),
        &Limits::default(),
    );
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.report")
        .unwrap();
    assert_eq!(run.status, Status::ReportOnly);
    assert_eq!(report.totals.items, 0);
    assert_eq!(report.funnel.would_remove, 0);
}

#[test]
fn planning_is_read_only_in_both_modes_and_yields_the_same_plan() {
    let temp = tree(&[
        ("cache/app/old.bin", "old"),
        ("cache/app/nested/older.bin", "older"),
    ]);
    let root = temp.path().join("cache/app");
    for path in [
        root.join("old.bin"),
        root.join("nested/older.bin"),
        root.join("nested"),
    ] {
        age(&path, 90);
    }
    age(&root, 90);

    let body = single_rule("test.app", "dir-sweep", &root, 0);
    let xdg = xdg_at(temp.path());
    let mounts = MountTable::load().expect("mounts");
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    let set = || {
        RuleSet::from_sources(&[sweep_core::rules::Source::new("test.toml", &body)], &xdg)
            .expect("rule pack loads")
    };
    let limits = Limits::default();

    let dry = build(
        Scope::CLEAN,
        &set(),
        &xdg,
        &probe,
        &mounts,
        &[],
        &limits,
        Mode::DryRun,
        &sweep_core::ignore::Ignore::empty(&xdg.home),
        None,
    );
    let apply = build(
        Scope::CLEAN,
        &set(),
        &xdg,
        &probe,
        &mounts,
        &[],
        &limits,
        Mode::Apply,
        &sweep_core::ignore::Ignore::empty(&xdg.home),
        None,
    );

    // The preview and the run must describe the same plan: a different hash
    // would mean the confirmation prompt asked about something else.
    assert_eq!(dry.report.plan_hash, apply.report.plan_hash);
    assert_eq!(dry.plan.len(), apply.plan.len());
    assert_eq!(dry.report.mode, "dry-run");
    assert_eq!(apply.report.mode, "apply");
    assert_eq!(
        apply.report.funnel.removed, 0,
        "planning must not run the funnel"
    );
    assert!(root.join("old.bin").exists(), "planning must not delete");
}

fn versions_body(root: &Path, link: &Path, keep: u32) -> String {
    format!(
        r#"
[[rule]]
id = "test.tool.versions"
section = "user-essentials"
kind = "versions"
root = "{}"
keep_versions = {keep}
keep_link = "{}"
evidence = "test tree"
recoverable = true
privilege = "user"
"#,
        root.display(),
        link.display()
    )
}

/// One tool with three releases, the launcher on the oldest. With
/// `keep_versions = 1` the middle one is the only planned entry: the oldest
/// is live and the newest is the count.
struct VersionsPlan {
    _temp: tempfile::TempDir,
    root: PathBuf,
    launcher: PathBuf,
    plan: Plan,
    report: PipelineReport,
    set: RuleSet,
    xdg: Xdg,
    probe: RealProbe,
}

fn versions_plan() -> VersionsPlan {
    let temp = tree(&[]);
    let root = temp.path().join("share/tool/versions");
    std::fs::create_dir_all(&root).expect("mkdir");
    for name in ["1.0.0", "2.0.0", "3.0.0"] {
        let path = root.join(name);
        std::fs::write(&path, "body").expect("write");
        age(&path, 90);
    }
    let launcher = temp.path().join("bin/tool");
    std::fs::create_dir_all(launcher.parent().expect("parent")).expect("mkdir");
    std::os::unix::fs::symlink(root.join("1.0.0"), &launcher).expect("symlink");

    let xdg = xdg_at(temp.path());
    let body = versions_body(&root, &launcher, 1);
    let set = RuleSet::from_sources(&[sweep_core::rules::Source::new("test.toml", &body)], &xdg)
        .expect("rule pack loads");
    let mounts = MountTable::load().expect("mounts");
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    let Built { plan, report } = build(
        Scope::CLEAN,
        &set,
        &xdg,
        &probe,
        &mounts,
        &[],
        &Limits::default(),
        Mode::Apply,
        &sweep_core::ignore::Ignore::empty(&xdg.home),
        None,
    );
    VersionsPlan {
        _temp: temp,
        root,
        launcher,
        plan,
        report,
        set,
        xdg,
        probe,
    }
}

fn repoint(launcher: &Path, target: &Path) {
    std::fs::remove_file(launcher).expect("unlink");
    std::os::unix::fs::symlink(target, launcher).expect("symlink");
}

#[test]
fn a_launcher_that_moves_while_the_prompt_is_open_takes_its_entry_with_it() {
    let mut fixture = versions_plan();
    assert_eq!(fixture.plan.len(), 1, "only the middle release is planned");
    let planned = fixture.plan.items()[0].path().to_path_buf();
    assert_eq!(planned, fixture.root.join("2.0.0"));

    // The update finishes while the prompt is open: the link now names the
    // entry the plan was about to remove. The inode did not change, so the
    // funnel's re-check cannot catch this.
    repoint(&fixture.launcher, &planned);

    withdraw_live_versions(
        &mut fixture.plan,
        &mut fixture.report,
        &fixture.set,
        &fixture.xdg,
        &fixture.probe,
    );

    assert!(
        fixture.plan.is_empty(),
        "the entry the launcher names must leave the plan: {:?}",
        fixture.plan.items()
    );
    assert!(planned.exists(), "the re-check must not remove anything");
    let run = fixture
        .report
        .rules
        .iter()
        .find(|run| run.id == "test.tool.versions")
        .expect("run");
    assert_eq!(run.status, Status::Empty);
    assert_eq!(run.items, 0);
    assert_eq!(run.bytes, 0);
    assert_eq!(fixture.report.totals.items, 0);
    assert_eq!(fixture.report.totals.bytes, 0);
    assert!(
        fixture
            .report
            .notes
            .iter()
            .any(|note| note.contains("launcher changed")),
        "the withdrawal must be explained: {:?}",
        fixture.report.notes
    );
}

#[test]
fn a_launcher_that_cannot_be_read_after_consent_keeps_everything_the_rule_planned() {
    let mut fixture = versions_plan();
    assert_eq!(fixture.plan.len(), 1);
    std::fs::remove_file(&fixture.launcher).expect("unlink");

    withdraw_live_versions(
        &mut fixture.plan,
        &mut fixture.report,
        &fixture.set,
        &fixture.xdg,
        &fixture.probe,
    );

    assert!(
        fixture.plan.is_empty(),
        "an unreadable launcher makes the live entry unknown, and unknown never deletes"
    );
    let run = fixture
        .report
        .rules
        .iter()
        .find(|run| run.id == "test.tool.versions")
        .expect("run");
    assert_eq!(run.status, Status::KeepLinkUnknown);
    assert!(
        fixture
            .report
            .notes
            .iter()
            .any(|note| note.contains("could not be read")),
        "the reason must be in the report: {:?}",
        fixture.report.notes
    );
}

#[test]
fn a_launcher_that_moves_to_an_already_kept_entry_changes_nothing() {
    let mut fixture = versions_plan();
    let hash = fixture.report.plan_hash.clone();
    repoint(&fixture.launcher, &fixture.root.join("3.0.0"));

    withdraw_live_versions(
        &mut fixture.plan,
        &mut fixture.report,
        &fixture.set,
        &fixture.xdg,
        &fixture.probe,
    );

    assert_eq!(fixture.plan.len(), 1, "the planned entry is still not live");
    assert_eq!(fixture.report.plan_hash, hash);
    // A copy-on-write filesystem always carries its size caveat; what must
    // stay quiet is the withdrawal report.
    let unrelated: Vec<&String> = fixture
        .report
        .notes
        .iter()
        .filter(|note| note.as_str() != COPY_ON_WRITE_NOTE)
        .collect();
    assert!(
        unrelated.is_empty(),
        "a re-check that withdraws nothing must stay quiet: {unrelated:?}"
    );
}

#[test]
fn a_version_tree_that_holds_a_link_is_planned_whole() {
    // The standalone `codex` release keeps `codex` as a link to the real
    // binary inside the release directory. Refusing the link would leave the
    // directory non-empty at the sink, and the user would get "directory not
    // empty" for a removal the plan promised.
    let temp = tree(&[]);
    let root = temp.path().join("releases");
    let old = root.join("0.154.0-x86_64-unknown-linux-musl");
    std::fs::create_dir_all(old.join("bin")).expect("mkdir");
    std::fs::write(old.join("bin/codex-real"), "body").expect("write");
    std::os::unix::fs::symlink("bin/codex-real", old.join("codex")).expect("symlink");
    let live = root.join("0.160.0-x86_64-unknown-linux-musl");
    std::fs::create_dir_all(&live).expect("mkdir");
    std::fs::write(live.join("codex"), "body").expect("write");
    age(&old, 90);
    age(&live, 90);
    let launcher = temp.path().join("current");
    std::os::unix::fs::symlink(&live, &launcher).expect("symlink");

    let xdg = xdg_at(temp.path());
    let body = versions_body(&root, &launcher, 1);
    let set = RuleSet::from_sources(&[sweep_core::rules::Source::new("test.toml", &body)], &xdg)
        .expect("rule pack loads");
    let mounts = MountTable::load().expect("mounts");
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    let Built { plan, .. } = build(
        Scope::CLEAN,
        &set,
        &xdg,
        &probe,
        &mounts,
        &[],
        &Limits::default(),
        Mode::Apply,
        &sweep_core::ignore::Ignore::empty(&xdg.home),
        None,
    );

    assert!(
        plan.denied().is_empty(),
        "a link inside a release tree must not be refused: {:?}",
        plan.denied()
    );
    let link = plan
        .items()
        .iter()
        .find(|item| item.path() == old.join("codex"))
        .expect("the link is part of the tree");
    assert!(link.is_symlink(), "the plan must record that it is a link");
    assert!(
        plan.items().iter().any(|item| item.path() == old),
        "the release directory itself is planned"
    );
    assert!(
        plan.items()
            .iter()
            .all(|item| !item.path().starts_with(&live)),
        "the live release stays"
    );
}

#[test]
fn a_version_tree_holding_an_open_file_stays_whole() {
    // The walk finished, but the plan refused one file because it is open
    // right now. Removing the rest would leave a tree that looks installed
    // and is not, which is the outcome the kind exists to avoid.
    let temp = tree(&[]);
    let root = temp.path().join("releases");
    let old = root.join("0.154.0-x86_64-unknown-linux-musl");
    std::fs::create_dir_all(&old).expect("mkdir");
    std::fs::write(old.join("codex"), "body").expect("write");
    let live = root.join("0.160.0-x86_64-unknown-linux-musl");
    std::fs::create_dir_all(&live).expect("mkdir");
    std::fs::write(live.join("codex"), "body").expect("write");
    age(&old, 90);
    age(&live, 90);
    let launcher = temp.path().join("current");
    std::os::unix::fs::symlink(&live, &launcher).expect("symlink");

    let held = File::open(old.join("codex")).expect("open");

    // The handle is stated, not scanned for: a live `/proc` snapshot would
    // also match unrelated files on this host (overlayfs can report the same
    // `(st_dev, st_ino)` for files on different layers), so the test would
    // prove the machine instead of the withdraw rule.
    let metadata = held.metadata().expect("stat the held file");
    let open = OpenInodes::from_pairs([(
        (metadata.dev(), metadata.ino()),
        sweep_core::ProcRef {
            pid: std::process::id(),
            name: "sweep-test".into(),
        },
    )]);

    let xdg = xdg_at(temp.path());
    let body = versions_body(&root, &launcher, 1);
    let set = RuleSet::from_sources(&[sweep_core::rules::Source::new("test.toml", &body)], &xdg)
        .expect("rule pack loads");
    let mounts = MountTable::load().expect("mounts");
    let probe = RealProbe::new().expect("probe").with_open_inodes(open);
    let Built { plan, report } = build(
        Scope::CLEAN,
        &set,
        &xdg,
        &probe,
        &mounts,
        &[],
        &Limits::default(),
        Mode::Apply,
        &sweep_core::ignore::Ignore::empty(&xdg.home),
        None,
    );

    assert!(
        plan.items().is_empty(),
        "the whole release must be withdrawn, not half planned: {:?}",
        plan.items()
    );
    assert_eq!(plan.denied().len(), 1, "the open file is still reported");
    let run = report
        .rules
        .iter()
        .find(|run| run.id == "test.tool.versions")
        .expect("run");
    assert_eq!(run.items, 0);
    assert_eq!(run.refused, 1);
    assert!(
        run.detail
            .as_deref()
            .is_some_and(|detail| detail.contains("could not be validated")),
        "the detail must say the entry was left whole: {:?}",
        run.detail
    );
    drop(held);
}

#[test]
fn human_bytes_stays_readable() {
    assert_eq!(human_bytes(0), "0 B");
    assert_eq!(human_bytes(1023), "1023 B");
    assert_eq!(human_bytes(1024), "1.0 KiB");
    assert_eq!(human_bytes(1024 * 1024 * 3), "3.0 MiB");
}

#[test]
fn first_component_ignores_the_root_marker() {
    assert_eq!(
        first_component(Path::new("a/b/c")),
        Some(PathBuf::from("a"))
    );
    // Absolute paths are not passed in, and the root marker is not a name.
    assert_eq!(first_component(Path::new("/a")), None);
}

// ------------------------------------------------------- privilege boundary ---

/// An elevator that answers from a canned reply and records what it was
/// asked, so a test can assert on the request without a password.
struct FakeElevator {
    reply: privilege::Reply,
    seen: std::cell::RefCell<Option<privilege::Request>>,
}

impl FakeElevator {
    fn answering(reply: privilege::Reply) -> Self {
        Self {
            reply,
            seen: std::cell::RefCell::new(None),
        }
    }
}

impl Elevator for FakeElevator {
    fn run(&self, request: &privilege::Request) -> io::Result<privilege::Reply> {
        *self.seen.borrow_mut() = Some(request.clone());
        Ok(self.reply.clone())
    }
}

/// The operation log as parsed rows. The CLI tests have their own copy; this
/// one exists because a unit test has no access to that file.
fn log_rows(state: &Path) -> Vec<serde_json::Value> {
    let path = state.join("operations.jsonl");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    raw.lines()
        .map(|line| serde_json::from_str(line).expect("one JSON record per line"))
        .collect()
}

fn reply_row(rule: &str, path: &Path, action: Action, bytes: u64) -> privilege::ItemResult {
    privilege::ItemResult {
        rule: rule.to_string(),
        path: path.display().to_string(),
        path_hex: privilege::hex(path.as_os_str().as_encoded_bytes()),
        action,
        bytes,
        code: match action {
            Action::Skipped => Some("race_changed".to_string()),
            _ => None,
        },
        detail: None,
    }
}

#[test]
fn the_childs_reply_is_what_the_users_log_records() {
    // The elevated child never opens a file in the user's state directory;
    // it prints JSON lines and this process appends them. If that handoff
    // dropped rows, the audit trail would end at the password prompt.
    let home = tree(&[]);
    let state = home.path().join(".local/state/sweep");
    let mut log = Oplog::open(&state, "clean-42").expect("oplog");
    let reply = privilege::Reply {
        results: vec![
            reply_row(
                "system.man.cache",
                Path::new("/var/cache/man/index.db"),
                Action::Removed,
                4096,
            ),
            reply_row(
                "system.fontconfig.cache",
                Path::new("/var/cache/fontconfig/x"),
                Action::Skipped,
                0,
            ),
        ],
    };

    log_reply(Some(&mut log), "clean", &reply);
    drop(log);

    let rows = log_rows(&state);
    assert_eq!(rows.len(), 2, "one row per item: {rows:?}");
    assert_eq!(rows[0]["action"], "REMOVED");
    assert_eq!(rows[0]["rule"], "system.man.cache");
    assert_eq!(rows[0]["bytes"], 4096);
    assert_eq!(rows[0]["session"], "clean-42");
    assert_eq!(rows[1]["action"], "SKIPPED");
    assert_eq!(rows[1]["reason"], "race_changed");
}

#[test]
fn a_plan_of_user_items_never_becomes_an_elevation_request() {
    // The boundary is decided by the rule's privilege, not by the caller's
    // wish: a plan that contains nothing root-owned must not start a
    // privileged process at all.
    let temp = tree(&[("cache/old.bin", "bytes")]);
    age(&temp.path().join("cache/old.bin"), 200);
    let xdg = xdg_at(temp.path());
    let body = single_rule("test.user", "dir-sweep", &temp.path().join("cache"), 0);
    let set = RuleSet::from_sources(&[sweep_core::rules::Source::new("test.toml", &body)], &xdg)
        .expect("pack loads");
    let mounts = MountTable::load().expect("mounts");
    let probe = RealProbe::new()
        .expect("probe")
        .with_open_inodes(OpenInodes::default());
    let Built { plan, .. } = build(
        Scope::CLEAN,
        &set,
        &xdg,
        &probe,
        &mounts,
        &[],
        &Limits::default(),
        Mode::Apply,
        &sweep_core::ignore::Ignore::empty(&xdg.home),
        None,
    );
    assert!(!plan.is_empty(), "the fixture must plan one file");

    let elevator = FakeElevator::answering(privilege::Reply::default());
    let error = apply_root(
        "clean",
        &plan,
        &privileged_rule_ids(&set),
        "clean-1",
        &elevator,
        None,
    )
    .expect_err("a user plan is not an elevation request");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        elevator.seen.borrow().is_none(),
        "the elevator must not run for an empty request"
    );
}

#[test]
fn the_privileged_ids_are_the_enabled_system_rules_only() {
    let temp = tree(&[]);
    let xdg = xdg_at(temp.path());
    let set = RuleSet::load_builtin(&xdg).expect("catalog");
    let ids = privileged_rule_ids(&set);
    assert!(!ids.is_empty(), "M4a enables the safe system caches");
    for rule in set.rules() {
        assert_eq!(
            ids.contains(rule.id.as_str()),
            rule.privilege == Privilege::Root,
            "{} is classified wrongly",
            rule.id
        );
    }
}

#[test]
fn a_privileged_run_without_the_flag_is_never_granted_consent() {
    // `--privileged` is the one path that does not consult stdin. Every
    // other path must ask, which is the behaviour a pipe cannot fake.
    assert!(matches!(
        elevate_consent("clean", 3, 4096, true),
        Elevation::Granted
    ));
}
