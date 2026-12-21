use crate::common::*;

#[test]
fn an_unknown_command_is_a_usage_error() {
    let output = run(&["definitely-not-a-command"]);
    assert_eq!(
        output.code,
        Some(2),
        "clap reports usage errors with 2, not 1"
    );
    assert!(
        !output.stderr.is_empty(),
        "a usage error must explain itself"
    );
}

// --------------------------------------------------------------- status ---

#[test]
fn status_is_read_only_and_reports_the_last_applied_run() {
    let home = home();
    write(
        home.path(),
        "notes/todo.md",
        "the status command must not touch this",
    );
    // A finished session followed by nothing: the tail of the log is the run
    // status should describe.
    write(
        home.path(),
        ".local/state/sweep/operations.jsonl",
        concat!(
            r#"{"ts":"2020-01-01T00:00:00Z","cmd":"purge","session":"purge-1","action":"REMOVED","rule":"project.artifacts.sources","path":"/home/u/a","bytes":4096}"#,
            "\n",
            r#"{"ts":"2020-01-02T00:00:00Z","cmd":"clean","session":"clean-2","action":"REMOVED","rule":"dev.cargo.crate-cache","path":"/home/u/b","bytes":1024}"#,
            "\n",
            r#"{"ts":"2020-01-02T00:00:01Z","cmd":"clean","session":"clean-2","action":"REMOVED","rule":"dev.cargo.crate-cache","path":"/home/u/c","bytes":1024}"#,
            "\n",
            r#"{"ts":"2020-01-02T00:00:02Z","cmd":"clean","session":"clean-2","action":"SKIPPED","rule":"dev.cargo.crate-cache","path":"/home/u/d","bytes":0}"#,
            "\n",
        ),
    );
    let before = snapshot(home.path());

    let output = run_in(home.path(), &["status"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("sweep status —"),
        "the header must say what this is:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("last sweep")
            && output.stdout.contains("2 items")
            && output.stdout.contains("2.0 KiB"),
        "the run's own totals must be readable without opening the log:\n{}",
        output.stdout
    );
    assert!(
        !output.stdout.contains("purge-1"),
        "only the last session is described, not every run in history:\n{}",
        output.stdout
    );
    assert_eq!(
        before,
        snapshot(home.path()),
        "status is read-only: no file below HOME may change"
    );

    let json = run_in(home.path(), &["status", "--json"]);
    assert_eq!(json.code, Some(0), "stderr: {}", json.stderr);
    let report: serde_json::Value = serde_json::from_str(&json.stdout).expect("one document");
    let ids: Vec<&str> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["id"].as_str())
        .collect();
    for id in [
        "disk",
        "inodes",
        "memory",
        "load",
        "pacman.cache",
        "pacman.orphans",
        "orphan.cache",
        "trash",
        "systemd.user-units",
        "last.run",
    ] {
        assert!(ids.contains(&id), "status must report {id}: {ids:?}");
    }
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        report["generated_at"]
            .as_str()
            .unwrap_or_default()
            .ends_with('Z'),
        "the timestamp is RFC 3339 UTC: {}",
        report["generated_at"]
    );
    assert!(
        report["host"]["kernel"].as_str().unwrap_or_default().len() > 1,
        "the host block is what makes a pasted report readable: {}",
        report["host"]
    );
    assert!(
        report["health"] == "ok" || report["health"] == "attention",
        "health is a two-value verdict: {}",
        report["health"]
    );
}

#[test]
fn status_names_an_orphaned_user_unit_and_the_command_that_retires_it() {
    let home = home();
    let binary = home.path().join("bin/real-program");
    std::fs::create_dir_all(binary.parent().unwrap()).expect("mkdir");
    std::fs::write(&binary, b"#!/bin/sh\n").expect("write");

    write(
        home.path(),
        ".config/systemd/user/gone.service",
        "[Service]\nExecStart=/nonexistent/sweep-test-program\n",
    );
    write(
        home.path(),
        ".config/systemd/user/present.service",
        &format!("[Service]\nExecStart={}\n", binary.display()),
    );

    let output = run_in(home.path(), &["status", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let row = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["id"] == "systemd.user-units")
        .expect("the row is always present");

    assert_eq!(row["state"], "attention", "{row}");
    assert!(
        row["value"]
            .as_str()
            .unwrap_or_default()
            .contains("gone.service"),
        "the row must name the unit that cannot start: {row}"
    );
    assert_eq!(
        row["next"], "systemctl --user disable --now gone.service",
        "a finding without the command that acts on it is a dashboard row: {row}"
    );

    // The row is read-only like the rest of status: nothing below HOME changes.
    let before = snapshot(home.path());
    let again = run_in(home.path(), &["status"]);
    assert_eq!(again.code, Some(0), "stderr: {}", again.stderr);
    assert_eq!(before, snapshot(home.path()), "status writes nothing");

    // A machine with no unit directory is "not available", not a finding.
    let empty = tempfile::tempdir().expect("tempdir");
    let quiet = run_in(empty.path(), &["status", "--json"]);
    assert_eq!(quiet.code, Some(0), "stderr: {}", quiet.stderr);
    let report: serde_json::Value = serde_json::from_str(&quiet.stdout).expect("one document");
    let row = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["id"] == "systemd.user-units")
        .expect("the row is always present");
    assert_eq!(row["state"], "info", "{row}");
    assert!(row["unavailable"].is_string(), "{row}");
}

#[test]
fn status_reports_a_cache_directory_nothing_names_without_offering_to_delete_it() {
    let home = home();
    let cache = home.path().join(".cache/GoneApp");
    std::fs::create_dir_all(&cache).expect("mkdir");
    write_blob(&cache.join("blob"));

    let output = run_in(home.path(), &["status", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let row = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["id"] == "orphan.cache")
        .expect("the row is always present");

    assert_eq!(
        row["state"], "info",
        "a report-only row is never attention: {row}"
    );
    assert!(
        row["value"]
            .as_str()
            .unwrap_or_default()
            .contains("GoneApp"),
        "the row names the largest directory: {row}"
    );
    assert_eq!(
        row.get("next").and_then(|v| v.as_str()),
        Some("sweep orphans"),
        "the row points to the orphans command: {row}"
    );

    // The row is read-only: nothing below HOME changes.
    let before = snapshot(home.path());
    let again = run_in(home.path(), &["status"]);
    assert_eq!(again.code, Some(0), "stderr: {}", again.stderr);
    assert_eq!(before, snapshot(home.path()), "status writes nothing");
}

#[test]
fn aur_takes_the_built_archive_and_leaves_the_recipe_beside_it() {
    let home = home();
    write(
        home.path(),
        ".cache/paru/clone/tool/PKGBUILD",
        "pkgname=tool",
    );
    write(
        home.path(),
        ".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst",
        "archive",
    );
    write(
        home.path(),
        ".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst.sig",
        "signature",
    );
    // The source makepkg downloaded is not output: if upstream republished the
    // tarball, this copy is the one whose checksum still matches.
    write(
        home.path(),
        ".cache/paru/clone/tool/tool-1.0.tar.gz",
        "source",
    );
    write(
        home.path(),
        ".cache/paru/clone/tool/.git/config",
        "[remote]",
    );
    // Built minutes ago: it may be about to be installed with `pacman -U`.
    write(
        home.path(),
        ".cache/paru/clone/tool/fresh-1.0-1-x86_64.pkg.tar.zst",
        "archive",
    );
    write(home.path(), ".cache/yay/other/PKGBUILD", "pkgname=other");
    write(
        home.path(),
        ".cache/yay/other/other-1.0-1-x86_64.pkg.tar.zst",
        "archive",
    );

    for relative in [
        ".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst",
        ".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst.sig",
        ".cache/paru/clone/tool/tool-1.0.tar.gz",
        ".cache/paru/clone/tool/PKGBUILD",
        ".cache/paru/clone/tool/.git/config",
        ".cache/yay/other/PKGBUILD",
        ".cache/yay/other/other-1.0-1-x86_64.pkg.tar.zst",
    ] {
        age_file(&home.path().join(relative), 60);
    }

    let before = snapshot(home.path());
    let dry = run_in(home.path(), &["aur", "--dry-run", "-v"]);
    assert_eq!(dry.code, Some(0), "stderr: {}", dry.stderr);
    assert!(
        dry.stdout
            .contains("sweep aur — dry run, nothing is deleted"),
        "the header must name the command:\n{}",
        dry.stdout
    );
    assert!(
        dry.stdout.contains("never deleted"),
        "the clone directory is reported, not swept:\n{}",
        dry.stdout
    );
    assert_eq!(before, snapshot(home.path()), "a dry run writes nothing");

    let applied = run_in(home.path(), &["aur", "--yes"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);

    for gone in [
        ".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst",
        ".cache/yay/other/other-1.0-1-x86_64.pkg.tar.zst",
    ] {
        assert!(
            !home.path().join(gone).exists(),
            "the built archive is reproducible and must be gone: {gone}"
        );
    }
    for kept in [
        ".cache/paru/clone/tool/PKGBUILD",
        ".cache/paru/clone/tool/tool-1.0.tar.gz",
        ".cache/paru/clone/tool/.git/config",
        ".cache/paru/clone/tool/fresh-1.0-1-x86_64.pkg.tar.zst",
        ".cache/yay/other/PKGBUILD",
    ] {
        assert!(
            home.path().join(kept).exists(),
            "nothing but the built archive may be removed: {kept}"
        );
    }

    let rows = log_rows(home.path());
    assert!(!rows.is_empty(), "an applied aur run must be logged");
    for row in &rows {
        assert_eq!(row["cmd"], "aur", "the log must name the command: {row}");
        assert!(
            row["session"]
                .as_str()
                .unwrap_or_default()
                .starts_with("aur-"),
            "the session separates aur rows from clean rows: {row}"
        );
    }
}

#[test]
fn the_clone_report_measures_what_the_archive_rule_leaves_behind() {
    // The two AUR rules share one root. The archive rule takes `*.pkg.tar.*`,
    // so the clone report must not count those bytes again - otherwise the row
    // says "16.8 GiB measured, never deleted" about a tree the same run empties
    // by 7.3 GiB - and it must reach into `src/`, where makepkg's extracted
    // sources live, or the number describes only the top two levels.
    let home = home();
    write(
        home.path(),
        ".cache/paru/clone/tool/PKGBUILD",
        "pkgname=tool",
    );
    write(
        home.path(),
        ".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst",
        "archive",
    );
    write(
        home.path(),
        ".cache/paru/clone/tool/tool-1.0.tar.gz",
        "source",
    );
    write(
        home.path(),
        ".cache/paru/clone/tool/src/deep/nested/file",
        "extracted",
    );

    let output = run_in(home.path(), &["aur", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value =
        serde_json::from_str(&output.stdout).expect("one JSON document");
    let row = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|row| row["id"] == "aur.paru.clones")
        .expect("the clone rule is part of the section");
    let detail = row["detail"].as_str().unwrap_or_default();
    assert!(
        detail.starts_with("7 entries, "),
        "the archive is the sibling rule's, and the nested source counts: {row}"
    );
    assert!(
        detail.contains("never deleted"),
        "the row has to say nothing is taken: {row}"
    );
}

/// `purge` prints the same plan document `clean` does, and this is what says so.
///
/// The report is a machine contract: a script reads `totals`, `rules` and
/// `plan_hash`, so a renamed key is a broken caller even though the text mode
/// still looks right. `clean` and the other commands had a shape test; `purge`
/// printed JSON that nothing pinned.
#[test]
fn purge_dry_run_json_is_one_document_with_the_plan_shape() {
    let home = project_home();
    let first = run_in(home.path(), &["purge", "--dry-run", "--json"]);
    let second = run_in(home.path(), &["purge", "--dry-run", "--json"]);
    assert_eq!(first.code, Some(0), "stderr: {}", first.stderr);
    assert_eq!(second.code, Some(0), "stderr: {}", second.stderr);

    let first: serde_json::Value = serde_json::from_str(&first.stdout).expect("one document");
    let second: serde_json::Value = serde_json::from_str(&second.stdout).expect("one document");

    assert_eq!(first["command"], "purge", "the document names its command");
    assert_eq!(first["mode"], "dry-run");
    assert_eq!(
        first["elevation"],
        serde_json::Value::Null,
        "purge never elevates"
    );
    assert_eq!(
        first["log"],
        serde_json::Value::Null,
        "a dry run writes no log"
    );
    assert!(
        first["refusals"].is_array(),
        "refusals is present and empty rather than absent: {first}"
    );
    assert!(
        first["totals"]["items"].as_u64().unwrap_or(0) > 0,
        "the fixture must plan something: {first}"
    );
    assert!(
        first["totals"]["bytes"].as_u64().unwrap_or(0) > 0,
        "the fixture must plan bytes: {first}"
    );
    let hash = first["plan_hash"].as_str().expect("plan_hash");
    assert_eq!(hash.len(), 16, "the hash is 64 bits, hex encoded: {hash}");
    assert_eq!(
        first["plan_hash"], second["plan_hash"],
        "the same tree must produce the same plan identity"
    );
    let rules = first["rules"].as_array().expect("rules");
    assert!(!rules.is_empty(), "the per-rule section is the point");
    for rule in rules {
        assert!(rule["id"].is_string(), "a rule row names its id: {rule}");
        assert!(
            rule["items"].is_number(),
            "a rule row counts its items: {rule}"
        );
    }
}

#[test]
fn optimize_json_is_one_document_with_its_own_shape() {
    let (home, bin) = optimize_home();
    stub(&bin, "fc-cache");

    let before = snapshot(home.path());
    let output = run_with_path(home.path(), &bin, &["optimize", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);

    // `optimize` does not share the plan document: it reports outcomes, because
    // its tasks change the machine instead of deleting a planned set.
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    let stamp = report["generated_at"].as_str().expect("generated_at");
    assert_eq!(stamp.len(), 20, "RFC 3339 to the second: {stamp}");

    let outcomes = report["outcomes"].as_array().expect("outcomes");
    assert!(!outcomes.is_empty(), "every task gets an outcome");
    for outcome in outcomes {
        assert!(
            outcome["id"].is_string(),
            "an outcome names its task: {outcome}"
        );
        assert!(outcome["title"].is_string(), "...and its title: {outcome}");
        assert!(
            outcome["state"].is_string(),
            "the state is a word, not a number: {outcome}"
        );
        assert!(
            outcome["seconds"].is_number(),
            "the timing is present even in a dry run: {outcome}"
        );
    }
    assert!(
        outcomes.iter().any(|outcome| outcome["state"] == "planned"),
        "the stub and the cache directory must schedule at least one task: {report}"
    );
    assert_eq!(
        before,
        snapshot(home.path()),
        "a dry run must not run a task or write anything below HOME"
    );

    let applied = run_with_path(home.path(), &bin, &["optimize", "--yes", "--json"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);
    let applied: serde_json::Value = serde_json::from_str(&applied.stdout).expect("one document");
    assert_eq!(applied["dry_run"], false);
    assert!(
        applied["outcomes"]
            .as_array()
            .expect("outcomes")
            .iter()
            .any(|outcome| outcome["state"] == "ok"),
        "an applied run reports what it did: {applied}"
    );
}

#[test]
fn purge_requires_the_manifests_it_removes_around() {
    let home = project_home();
    let before = snapshot(home.path());

    let dry = run_in(home.path(), &["purge", "--dry-run"]);
    assert_eq!(dry.code, Some(0), "stderr: {}", dry.stderr);
    assert!(
        dry.stdout
            .contains("sweep purge — dry run, nothing is deleted"),
        "the header must name the command: \n{}",
        dry.stdout
    );
    assert!(
        dry.stdout.contains("would be removed permanently"),
        "the fixture must plan something:\n{}",
        dry.stdout
    );
    assert_eq!(
        before,
        snapshot(home.path()),
        "a dry run must not create, remove or move anything below HOME"
    );

    let applied = run_in(home.path(), &["purge", "--yes"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);
    assert!(
        applied.stdout.contains("Removed"),
        "the report must say what happened:\n{}",
        applied.stdout
    );

    for gone in ["web/node_modules", "rustproj/target", "pyproj/.venv"] {
        assert!(
            !home.path().join(gone).exists(),
            "the build directory must be gone: {gone}"
        );
    }
    for kept in [
        "web/package.json",
        "web/src/index.js",
        "rustproj/Cargo.toml",
        "rustproj/src/main.rs",
        "pyproj/pyproject.toml",
        "pyproj/pkg/mod.py",
        "stray/node_modules/x/index.js",
        "notes/todo.md",
    ] {
        assert!(
            home.path().join(kept).exists(),
            "a purge removes artifacts, never the project: {kept}"
        );
    }
    assert!(
        std::fs::symlink_metadata(home.path().join("web/node_modules/.bin/left-pad")).is_err(),
        "a link inside a removed artifact goes with it"
    );
    assert_eq!(
        std::fs::read_to_string(home.path().join("tools/python3")).expect("interpreter fixture"),
        "interpreter fixture",
        "unlinking the venv interpreter never touches its target"
    );

    let rows = log_rows(home.path());
    assert!(!rows.is_empty(), "an applied purge must be logged");
    for row in &rows {
        assert_eq!(row["cmd"], "purge", "the log must name the command: {row}");
        assert!(
            row["session"]
                .as_str()
                .unwrap_or_default()
                .starts_with("purge-"),
            "the session separates purge rows from clean rows: {row}"
        );
    }
}

#[test]
fn purge_without_yes_on_a_pipe_declines_and_writes_nothing() {
    let home = project_home();
    let before = snapshot(home.path());

    let output = run_in(home.path(), &["purge"]);
    assert_eq!(output.code, Some(5), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("--yes"),
        "the refusal must name the flag that turns the question off: {:?}",
        output.stderr
    );
    assert_eq!(
        before,
        snapshot(home.path()),
        "a declined purge writes nothing"
    );
    assert!(home.path().join("web/node_modules").exists());
}

#[test]
fn an_unknown_section_is_a_usage_error() {
    let home = home();
    let output = run_in(home.path(), &["clean", "--dry-run", "--only", "nope"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("unknown section"),
        "the error must list the sections a user could type: {:?}",
        output.stderr
    );
}

#[test]
fn analyze_largest_reads_the_tree_and_deletes_nothing() {
    let home = analyzed_home();
    let before = snapshot(home.path());

    let output = run_in(home.path(), &["analyze", "--largest", "2"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("big.iso"),
        "the biggest file must lead the report:\n{}",
        output.stdout
    );
    assert!(
        !output.stdout.contains("notes.txt"),
        "only N rows are printed:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("Nothing was deleted."),
        "the report must say it only read:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("complete"),
        "a small tree is walked whole:\n{}",
        output.stdout
    );
    assert_eq!(snapshot(home.path()), before, "the report is read-only");
    assert!(
        !home
            .path()
            .join(".local/state/sweep/operations.jsonl")
            .exists(),
        "a read-only report writes no operation row"
    );
}

#[test]
fn analyze_largest_json_is_one_document_with_the_same_rows() {
    let home = analyzed_home();
    let before = snapshot(home.path());

    let output = run_in(home.path(), &["analyze", "--largest", "3", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    assert_eq!(report["scanned"]["complete"], true);
    assert_eq!(report["scanned"]["files"], 3);
    let rows = report["largest"].as_array().expect("rows");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["bytes"].as_u64(), Some(64 * 1024));
    assert!(rows[0]["path"]
        .as_str()
        .unwrap_or_default()
        .ends_with("media/big.iso"));
    assert!(
        rows[0]["modified_days"].as_u64().unwrap_or(0) >= 39,
        "the report says how old the file is: {}",
        rows[0]
    );
    assert_eq!(snapshot(home.path()), before);
}

#[test]
fn a_bare_analyze_without_a_terminal_names_the_mode_that_works() {
    let home = analyzed_home();
    let before = snapshot(home.path());

    // The tests run with both ends on a pipe, which is exactly the case the
    // gate exists for: a full-screen explorer cannot draw there.
    let output = run_in(home.path(), &["analyze"]);
    assert_eq!(output.code, Some(78), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("--largest"),
        "the refusal must name the mode that works in a pipe: {:?}",
        output.stderr
    );
    assert_eq!(snapshot(home.path()), before, "a refusal changes nothing");
}

#[test]
fn analyze_largest_zero_is_a_usage_error() {
    let home = home();
    let output = run_in(home.path(), &["analyze", "--largest", "0"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
}

// ------------------------------------------------------------- history (M7) ---

#[test]
fn history_of_a_missing_log_explains_itself_and_exits_zero() {
    let home = home();
    let output = run_in(home.path(), &["history"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("nothing recorded yet"),
        "an empty history is not an error:\n{}",
        output.stdout
    );
    assert!(
        !home
            .path()
            .join(".local/state/sweep/operations.jsonl")
            .exists(),
        "reading history must not create the log"
    );
}

#[test]
fn history_limit_is_validated() {
    let home = home();
    let output = run_in(home.path(), &["history", "--limit", "0"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
}

#[test]
fn optimize_dry_run_lists_the_tasks_and_runs_nothing() {
    let (home, bin) = optimize_home();
    for name in [
        "fc-cache",
        "update-desktop-database",
        "update-mime-database",
    ] {
        stub(&bin, name);
    }
    let before = snapshot(home.path());

    let output = run_with_path(home.path(), &bin, &["optimize", "--dry-run"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    for task in ["font-cache", "desktop-database", "mime-database"] {
        assert!(
            output.stdout.contains(task),
            "`{task}` is missing from the plan:\n{}",
            output.stdout
        );
    }
    assert!(
        output.stdout.contains("sudo fstrim --all"),
        "privileged maintenance is named, not run:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("nothing was run"),
        "a dry run must say so:\n{}",
        output.stdout
    );
    assert_eq!(snapshot(home.path()), before, "a dry run changes nothing");
}

/// The journal looks like a user task and is not one.
///
/// journald writes `user-<uid>.journal` as root into a directory the user
/// cannot write, so `journalctl --user --vacuum-time` prints `Permission
/// denied` for every file, exits 0 and frees nothing. Sweep therefore never
/// runs it as the user; the root command is printed with the system-wide half.
/// A future task table that re-adds it fails here rather than on a user's disk.
#[test]
fn the_journal_is_not_a_user_task() {
    let (home, bin) = optimize_home();
    for name in [
        "journalctl",
        "fc-cache",
        "update-desktop-database",
        "update-mime-database",
    ] {
        stub(&bin, name);
    }

    let plan = run_with_path(home.path(), &bin, &["optimize", "--dry-run"]);
    assert_eq!(plan.code, Some(0), "stderr: {}", plan.stderr);
    assert!(
        !plan.stdout.contains("journal-vacuum"),
        "the journal is not a user-side task:\n{}",
        plan.stdout
    );
    assert!(
        plan.stdout.contains("sudo journalctl --vacuum-time=2weeks"),
        "the root command is still named:\n{}",
        plan.stdout
    );

    let run = run_with_path(home.path(), &bin, &["optimize", "--yes"]);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let marker = std::fs::read_to_string(home.path().join("marker")).expect("marker");
    assert!(
        !marker.lines().any(|line| line == "journalctl"),
        "sweep ran journalctl as the user, which can only free 0B:\n{marker}"
    );
    assert_eq!(log_rows(home.path()).len(), 3, "one row per user-side task");
}

#[test]
fn optimize_runs_what_it_planned_and_records_it() {
    let (home, bin) = optimize_home();
    let names = [
        "fc-cache",
        "update-desktop-database",
        "update-mime-database",
    ];
    for name in names {
        stub(&bin, name);
    }

    let output = run_with_path(home.path(), &bin, &["optimize", "--yes"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let marker = std::fs::read_to_string(home.path().join("marker")).expect("marker");
    for name in names {
        assert!(
            marker.lines().any(|line| line == name),
            "`{name}` was planned but never ran:\n{marker}"
        );
    }

    let rows = log_rows(home.path());
    assert_eq!(rows.len(), names.len(), "one row per task: {rows:?}");
    assert!(
        rows.iter().all(|row| row["action"] == "REBUILT"),
        "{rows:?}"
    );
    assert!(rows.iter().all(|row| row["cmd"] == "optimize"), "{rows:?}");

    let history = run_in(home.path(), &["history", "--json"]);
    let report: serde_json::Value = serde_json::from_str(&history.stdout).expect("json");
    assert_eq!(report["sessions"][0]["command"], "optimize");
    assert_eq!(report["sessions"][0]["counts"]["rebuilt"], 3);
}

#[test]
fn optimize_without_yes_on_a_pipe_declines_and_runs_nothing() {
    let (home, bin) = optimize_home();
    stub(&bin, "fc-cache");
    let before = snapshot(home.path());

    let output = run_with_path(home.path(), &bin, &["optimize"]);
    assert_eq!(output.code, Some(5), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("--yes"),
        "the refusal names the way forward: {:?}",
        output.stderr
    );
    assert!(
        !home.path().join("marker").exists(),
        "nothing may run when the question was never answered"
    );
    assert_eq!(snapshot(home.path()), before);
}

#[test]
fn optimize_skips_a_task_whose_program_is_missing() {
    let (home, bin) = optimize_home();
    // Only one of the three programs exists.
    stub(&bin, "fc-cache");

    let output = run_with_path(home.path(), &bin, &["optimize", "--yes"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output
            .stdout
            .contains("update-mime-database is not installed"),
        "a missing tool is named:\n{}",
        output.stdout
    );
    let marker = std::fs::read_to_string(home.path().join("marker")).expect("marker");
    assert_eq!(marker.trim(), "fc-cache", "only the present tool ran");
    assert_eq!(log_rows(home.path()).len(), 1);
}

#[test]
fn uninstall_with_no_name_is_an_inventory_and_removes_nothing() {
    let stub = Pacman::new();
    let before = snapshot(stub.home.path());

    let output = stub.run(&["uninstall"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("firefox"),
        "an explicit package is listed:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("geckodriver"),
        "an orphan is listed too:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("--dry-run"),
        "an inventory says how to look at a removal:\n{}",
        output.stdout
    );
    assert!(stub.elevator_calls().is_empty(), "nothing was elevated");
    assert_eq!(snapshot(stub.home.path()), before);
}

#[test]
fn uninstall_inventory_json_is_one_document_with_both_lists() {
    let stub = Pacman::new();
    let output = stub.run(&["uninstall", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let explicit = report["explicit"].as_array().expect("explicit");
    assert_eq!(explicit.len(), 3);
    assert_eq!(explicit[0]["name"], "firefox");
    assert_eq!(explicit[0]["version"], "159.0-1");
    let orphans = report["orphans"].as_array().expect("orphans");
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0]["name"], "geckodriver");
}

#[test]
fn uninstall_dry_run_shows_the_transaction_pacman_would_run() {
    let stub = Pacman::new();
    let before = snapshot(stub.home.path());

    let output = stub.run(&["uninstall", "firefox", "--dry-run"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("firefox"),
        "the named package is in the plan:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("geckodriver") && output.stdout.contains("(a dependency)"),
        "a dependency pacman added is marked as one:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("2 packages"),
        "the count is the transaction, not the request:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("pacman -Rs --noconfirm firefox"),
        "the exact argv is printed:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("dry run: nothing was removed"),
        "a dry run must say so:\n{}",
        output.stdout
    );
    assert!(
        stub.elevator_calls().is_empty(),
        "a dry run never elevates: {:?}",
        stub.elevator_calls()
    );
    assert_eq!(
        snapshot(stub.home.path()),
        before,
        "a dry run changes nothing"
    );
}

#[test]
fn uninstall_without_yes_on_a_pipe_declines_and_runs_nothing() {
    let stub = Pacman::new();
    let before = snapshot(stub.home.path());

    let output = stub.run(&["uninstall", "firefox"]);
    assert_eq!(output.code, Some(5), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("--yes"),
        "the refusal names the way forward: {:?}",
        output.stderr
    );
    assert!(
        output.stderr.contains("nothing was changed"),
        "the refusal says what did not happen: {:?}",
        output.stderr
    );
    assert!(
        stub.elevator_calls().is_empty(),
        "no question means no removal: {:?}",
        stub.elevator_calls()
    );
    assert_eq!(snapshot(stub.home.path()), before);
    assert!(
        !stub
            .home
            .path()
            .join(".local/state/sweep/operations.jsonl")
            .exists(),
        "a declined run logs nothing"
    );
}

#[test]
fn uninstall_yes_removes_through_the_elevator_and_logs_every_package() {
    let stub = Pacman::new();
    let output = stub.run(&["uninstall", "firefox", "--yes"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);

    let calls = stub.elevator_calls();
    assert_eq!(
        calls,
        ["pacman", "-Rs", "--noconfirm", "firefox"],
        "the elevated argv carries no path, no shell and no option of its own"
    );

    let rows = log_rows(stub.home.path());
    assert_eq!(
        rows.len(),
        2,
        "one row per package in the transaction: {rows:?}"
    );
    assert!(
        rows.iter().all(|row| row["action"] == "REMOVED"),
        "{rows:?}"
    );
    assert!(rows.iter().all(|row| row["cmd"] == "uninstall"), "{rows:?}");
    assert!(
        rows.iter().any(|row| row["path"] == "geckodriver"),
        "a dependency that went is recorded too: {rows:?}"
    );

    let history = run_in(stub.home.path(), &["history", "--json"]);
    let report: serde_json::Value = serde_json::from_str(&history.stdout).expect("json");
    assert_eq!(report["sessions"][0]["command"], "uninstall");
    assert_eq!(report["sessions"][0]["counts"]["removed"], 2);
}

#[test]
fn uninstall_refuses_a_package_the_system_needs() {
    let stub = Pacman::new();
    let before = snapshot(stub.home.path());

    let output = stub.run(&["uninstall", "base", "--yes"]);
    assert_eq!(output.code, Some(5), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("base") && output.stderr.contains("defines the system"),
        "the refusal names the package and why: {:?}",
        output.stderr
    );
    assert!(
        stub.elevator_calls().is_empty(),
        "a protected package never reaches pacman"
    );
    assert_eq!(snapshot(stub.home.path()), before);
}

#[test]
fn uninstall_refuses_a_name_that_is_not_installed_explicitly() {
    let stub = Pacman::new();
    let output = stub.run(&["uninstall", "nosuchpkg", "--yes"]);
    assert_eq!(output.code, Some(5), "stderr: {}", output.stderr);
    assert!(
        output
            .stderr
            .contains("not one of the explicitly installed"),
        "{:?}",
        output.stderr
    );
    assert!(stub.elevator_calls().is_empty());
}

#[test]
fn a_package_name_that_looks_like_an_option_is_a_usage_error() {
    let stub = Pacman::new();
    // Clap refuses it before sweep sees it, which is the cheapest place to
    // stop an option from being handed to a root program.
    let output = stub.run(&["uninstall", "-Syu", "--yes"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
    assert!(stub.elevator_calls().is_empty());
}

#[test]
fn uninstall_reports_when_pacman_refuses_the_transaction() {
    let stub = Pacman::new();
    std::fs::remove_file(stub.fixture.join("transaction")).expect("unset transaction");

    let output = stub.run(&["uninstall", "firefox", "--dry-run"]);
    assert_eq!(output.code, Some(1), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("pacman refused the transaction"),
        "{:?}",
        output.stderr
    );
    assert!(
        output.stderr.contains("target not found"),
        "pacman's own words are the reason: {:?}",
        output.stderr
    );
    assert!(stub.elevator_calls().is_empty());
}

#[test]
fn a_failed_removal_is_exit_one_and_logged_as_failed() {
    let stub = Pacman::new();
    // An elevator that refuses: the transaction was planned but did not happen.
    script(
        &stub.bin,
        "run0",
        "#!/bin/sh\nshift\nprintf '%s\\n' \"$@\" >> \"$MARKER\"\nexit 1\n",
    );

    let output = stub.run(&["uninstall", "firefox", "--yes"]);
    assert_eq!(output.code, Some(1), "stderr: {}", output.stderr);
    let rows = log_rows(stub.home.path());
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|row| row["action"] == "FAILED"), "{rows:?}");
    assert!(
        rows.iter().all(|row| row["reason"] == "pacman_failed"),
        "{rows:?}"
    );
}

#[test]
fn uninstall_dry_run_names_the_leftovers_a_real_run_would_move() {
    let stub = Pacman::new();
    write(stub.home.path(), ".config/firefox/profiles.ini", "keep me");
    let before = snapshot(stub.home.path());

    let output = stub.run(&["uninstall", "firefox", "--dry-run"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("~/.config/firefox"),
        "the leftover is part of the plan:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("a real run moves it to the trash"),
        "a dry run says the move would happen:\n{}",
        output.stdout
    );
    assert_eq!(
        snapshot(stub.home.path()),
        before,
        "a dry run moves nothing"
    );
    assert!(!stub.home.path().join(".local/share/Trash").exists());
}

#[test]
fn uninstall_yes_moves_the_leftovers_to_the_trash_and_leaves_a_record() {
    let stub = Pacman::new();
    write(stub.home.path(), ".config/firefox/profiles.ini", "keep me");
    write(stub.home.path(), ".cache/firefox/blob", "cache body");
    // A directory that merely starts with the name is somebody else's.
    write(stub.home.path(), ".config/firefox-dev/settings", "not mine");

    let output = stub.run(&["uninstall", "firefox", "--yes"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("moved 2 leftover paths"),
        "both exact-name paths moved:\n{}",
        output.stdout
    );

    let trash = stub.home.path().join(".local/share/Trash");
    assert!(!stub.home.path().join(".config/firefox").exists());
    assert!(!stub.home.path().join(".cache/firefox").exists());
    assert!(
        stub.home
            .path()
            .join(".config/firefox-dev/settings")
            .exists(),
        "a name that only starts with the package name is not evidence"
    );
    let files: Vec<String> = std::fs::read_dir(trash.join("files"))
        .expect("files")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(files.len(), 2, "{files:?}");
    assert!(files.iter().any(|name| name == "firefox"), "{files:?}");

    let info = std::fs::read_to_string(trash.join("info/firefox.trashinfo")).expect("record");
    assert!(info.contains("[Trash Info]"), "{info}");
    assert!(info.contains(".config/firefox"), "{info}");
    assert!(info.contains("DeletionDate="), "{info}");

    let rows = log_rows(stub.home.path());
    let trashed: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|row| row["action"] == "TRASHED")
        .collect();
    assert_eq!(trashed.len(), 2, "{rows:?}");
    assert!(
        trashed
            .iter()
            .all(|row| row["rule"] == "uninstall.leftover"),
        "{rows:?}"
    );
    assert!(
        trashed.iter().any(|row| row["path"]
            == stub
                .home
                .path()
                .join(".config/firefox")
                .display()
                .to_string()),
        "{rows:?}"
    );
}

#[test]
fn a_failed_removal_leaves_the_leftovers_where_they_are() {
    let stub = Pacman::new();
    write(stub.home.path(), ".config/firefox/profiles.ini", "keep me");
    script(
        &stub.bin,
        "run0",
        "#!/bin/sh\nshift\nprintf '%s\\n' \"$@\" >> \"$MARKER\"\nexit 1\n",
    );

    let output = stub.run(&["uninstall", "firefox", "--yes"]);
    assert_eq!(output.code, Some(1), "stderr: {}", output.stderr);
    assert!(
        stub.home
            .path()
            .join(".config/firefox/profiles.ini")
            .exists(),
        "the package is still installed, so its configuration is still in use"
    );
    assert!(!stub.home.path().join(".local/share/Trash").exists());
    let rows = log_rows(stub.home.path());
    assert!(
        rows.iter().all(|row| row["action"] == "FAILED"),
        "a failed removal logs no trash move: {rows:?}"
    );
}

#[test]
fn uninstall_dry_run_json_names_the_same_leftovers() {
    let stub = Pacman::new();
    write(stub.home.path(), ".config/firefox/profiles.ini", "keep me");

    let output = stub.run(&["uninstall", "firefox", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let leftovers = report["leftovers"].as_array().expect("leftovers");
    assert_eq!(leftovers.len(), 1, "{report}");
    assert_eq!(leftovers[0]["package"], "firefox");
    assert_eq!(leftovers[0]["root"], "config");
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["packages"], 2, "the transaction, not the request");
    assert_eq!(report["command"][2], "pacman");
    assert!(
        report["leftover_results"]
            .as_array()
            .expect("results")
            .is_empty(),
        "a dry run reports no outcome"
    );
}

// -------------------------------------------------- completions and man page ---
//
// Both print and exit. Neither may write into `$HOME`: a packaged command that
// creates files on request is a second install path with its own permissions
// and its own cleanup, for artifacts a package manager already owns.

#[test]
fn completions_print_a_script_for_each_shell() {
    for (shell, marker) in [
        ("bash", "_sweep()"),
        ("zsh", "#compdef sweep"),
        ("fish", "complete -c sweep"),
    ] {
        let temporary = home();
        let before = snapshot(temporary.path());
        let output = run_in(temporary.path(), &["completions", shell]);
        assert_eq!(output.code, Some(0), "{shell} stderr: {}", output.stderr);
        assert!(
            output.stdout.contains(marker),
            "the {shell} script must be about sweep, got:\n{}",
            &output.stdout[..output.stdout.len().min(400)]
        );
        assert!(
            !output.stdout.contains("__apply"),
            "the elevated child is not a user command, so it is not completed"
        );
        assert_eq!(
            snapshot(temporary.path()),
            before,
            "a completion script is printed, not installed"
        );
    }
}

#[test]
fn completions_refuse_a_shell_they_do_not_know() {
    let temporary = home();
    let before = snapshot(temporary.path());
    let output = run_in(temporary.path(), &["completions", "tcsh"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
    assert!(
        output.stdout.is_empty(),
        "a usage error prints nothing on stdout: {:?}",
        output.stdout
    );
    assert_eq!(snapshot(temporary.path()), before);
}

#[test]
fn the_man_page_is_roff_and_names_the_real_commands() {
    let temporary = home();
    let before = snapshot(temporary.path());
    let output = run_in(temporary.path(), &["__manpage"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.starts_with(".ie \\n(.g .ds Aq") || output.stdout.starts_with(".TH "),
        "a man page is roff, not markdown:\n{}",
        &output.stdout[..output.stdout.len().min(200)]
    );
    assert!(output.stdout.contains(".TH sweep 1"), "{}", output.stdout);
    for command in ["clean", "uninstall", "analyze", "completions"] {
        assert!(
            output.stdout.contains(command),
            "`{command}` is missing from the page"
        );
    }
    assert!(
        !output.stdout.contains("__apply"),
        "the elevated child is internal and stays out of the page"
    );
    assert!(
        !output.stdout.contains("sweep-help(1)") && !output.stdout.contains("sweep\\-help(1)"),
        "a page nobody ships must not be named"
    );
    assert_eq!(snapshot(temporary.path()), before);
}

#[test]
fn a_subcommand_has_its_own_page_under_the_name_the_top_page_uses() {
    let temporary = home();
    let before = snapshot(temporary.path());

    for (title, path) in [
        ("sweep-clean", vec!["clean"]),
        ("sweep-rules-list", vec!["rules", "list"]),
    ] {
        let mut args = vec!["__manpage"];
        args.extend(path.iter());
        let output = run_in(temporary.path(), &args);
        assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
        assert!(
            output.stdout.contains(&format!(".TH {title} 1")),
            "the page must be titled `{title}` so the reference resolves:\n{}",
            output.stdout
        );
        assert!(
            output
                .stdout
                .contains(&format!("{} \\- ", title.replace('-', "\\-"))),
            "the NAME line names the page:\n{}",
            output.stdout
        );
        assert!(
            !output.stdout.contains("--version"),
            "`sweep {}` has no --version, so its page must not offer one",
            path.join(" ")
        );
    }
    assert_eq!(snapshot(temporary.path()), before);
}

#[test]
fn a_page_for_something_that_is_not_a_command_is_a_usage_error() {
    let temporary = home();
    let output = run_in(temporary.path(), &["__manpage", "nosuchcommand"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("not a command of sweep"),
        "{:?}",
        output.stderr
    );
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
}

#[test]
fn orphans_lists_and_trashes_age_gated_candidates_safely() {
    let temporary = home();
    let old_dir = temporary.path().join(".cache/GoneOldApp");
    let fresh_dir = temporary.path().join(".cache/GoneFreshApp");
    std::fs::create_dir_all(&old_dir).expect("mkdir old");
    std::fs::create_dir_all(&fresh_dir).expect("mkdir fresh");

    let old_file = old_dir.join("data.bin");
    let fresh_file = fresh_dir.join("data.bin");
    std::fs::write(&old_file, vec![b'a'; 2 * 1024 * 1024]).expect("write old");
    std::fs::write(&fresh_file, vec![b'b'; 2 * 1024 * 1024]).expect("write fresh");

    let forty_days_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 86_400);
    let old_times = std::fs::FileTimes::new().set_modified(forty_days_ago);
    std::fs::File::options()
        .write(true)
        .open(&old_file)
        .expect("open old")
        .set_times(old_times)
        .expect("set_times old");
    std::fs::File::open(&old_dir)
        .expect("open old dir")
        .set_times(old_times)
        .expect("set_times old dir");

    let before = snapshot(temporary.path());
    let preview = run_in(
        temporary.path(),
        &["--json", "orphans", "--trash", "--dry-run"],
    );
    assert_eq!(preview.code, Some(0), "stderr: {}", preview.stderr);
    assert_eq!(before, snapshot(temporary.path()), "dry-run must not write");

    let parsed: serde_json::Value = serde_json::from_str(&preview.stdout).expect("json preview");
    let candidates = parsed["candidates"].as_array().expect("candidates");
    assert_eq!(candidates.len(), 2, "both candidates listed: {parsed}");

    let applied = run_in(temporary.path(), &["--json", "orphans", "--trash", "--yes"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);
    assert!(!old_dir.exists(), "old orphan moved to trash");
    assert!(fresh_dir.exists(), "fresh orphan preserved by min-age");

    let trash_files = temporary.path().join(".local/share/Trash/files");
    assert!(
        trash_files.join("GoneOldApp").exists(),
        "present in Trash/files"
    );

    let oplog =
        std::fs::read_to_string(temporary.path().join(".local/state/sweep/operations.jsonl"))
            .expect("operations.jsonl written");
    assert!(oplog.contains("\"cmd\":\"orphans\""), "oplog: {oplog}");
    assert!(oplog.contains("\"action\":\"TRASHED\""), "oplog: {oplog}");
}
