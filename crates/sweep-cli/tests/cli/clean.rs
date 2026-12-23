use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::common::*;

#[test]
fn clean_without_yes_on_a_pipe_declines_and_writes_nothing() {
    let home = home();
    let blob = firefox_cache(home.path());
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );
    let before = snapshot(home.path());

    // `Command::output` gives the child a null stdin, which is the case a cron
    // job hits: there is nobody to answer the prompt.
    //
    // Scoped to the section the fixture lives in. A bare run also plans the
    // root-owned system caches on the host, which would make this test depend on
    // the machine it runs on and ask a second question it is not about.
    let output = run_in(home.path(), &["clean", "--only", "browsers"]);
    assert_eq!(
        output.code,
        Some(5),
        "a declined run is exit 5, not a silent preview; stderr: {}",
        output.stderr
    );
    assert!(
        output.stderr.contains("--yes"),
        "the refusal must name the flag that turns the question off: {:?}",
        output.stderr
    );
    assert!(
        output.stderr.contains("nothing was changed"),
        "the refusal must say what did not happen: {:?}",
        output.stderr
    );
    assert!(
        output.stdout.is_empty(),
        "a declined run must not print a report: {:?}",
        output.stdout
    );

    assert_eq!(
        before,
        snapshot(home.path()),
        "a declined run must not create, remove or move anything below HOME"
    );
    assert!(blob.exists(), "the planned file is still there");
    assert!(
        !home.path().join(".local/state/sweep").exists(),
        "a declined run must not create the state directory"
    );
}

#[test]
fn an_unfinished_download_is_taken_only_after_it_is_abandoned() {
    let home = home();
    write(home.path(), "Downloads/film.mp4.part", "half a film");
    write(
        home.path(),
        "Downloads/arch/disk.iso.crdownload",
        "half an image",
    );
    write(home.path(), "Downloads/notes.txt", "a user document");
    // The retention is the whole safety argument: a transfer running right now
    // writes an mtime from seconds ago, so only an abandoned one is old.
    age_file(&home.path().join("Downloads/film.mp4.part"), 10);
    age_file(&home.path().join("Downloads/arch/disk.iso.crdownload"), 10);

    let output = run_in(
        home.path(),
        &["clean", "--yes", "--only", "user-essentials"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);

    assert!(!home.path().join("Downloads/film.mp4.part").exists());
    assert!(!home
        .path()
        .join("Downloads/arch/disk.iso.crdownload")
        .exists());
    assert!(
        home.path().join("Downloads/notes.txt").exists(),
        "the suffix is the target, not the directory"
    );
}

#[test]
fn a_fresh_download_in_progress_is_kept() {
    let home = home();
    write(home.path(), "Downloads/film.mp4.part", "still arriving");

    let output = run_in(
        home.path(),
        &["clean", "--yes", "--only", "user-essentials"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        home.path().join("Downloads/film.mp4.part").exists(),
        "a file written moments ago is a download that is still running"
    );
}

#[test]
fn clean_empties_the_trash_as_pairs_and_leaves_unpaired_payloads() {
    let home = home();
    write(
        home.path(),
        ".local/share/Trash/files/project/inner.txt",
        "body",
    );
    write(
        home.path(),
        ".local/share/Trash/info/project.trashinfo",
        "[Trash Info]\nPath=/tmp/project\nDeletionDate=2026-01-01T00:00:00\n",
    );
    // A payload with no record is not an entry: the desktop cannot see it either,
    // and removing it would be an unrecoverable delete sweep cannot describe.
    write(
        home.path(),
        ".local/share/Trash/files/unpaired.txt",
        "no record",
    );

    let output = run_in(
        home.path(),
        &["clean", "--yes", "--only", "user-essentials"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);

    let trash = home.path().join(".local/share/Trash");
    assert!(
        !trash.join("files/project").exists(),
        "the payload must be gone"
    );
    assert!(
        !trash.join("info/project.trashinfo").exists(),
        "the record must follow the payload"
    );
    assert!(
        trash.join("files/unpaired.txt").exists(),
        "an unpaired payload stays"
    );
    assert!(trash.join("files").exists(), "the trash itself stays");
    assert!(trash.join("info").exists());

    let rows = log_rows(home.path());
    let removed: BTreeSet<PathBuf> = rows
        .iter()
        .filter(|row| row["action"] == "REMOVED")
        .map(|row| PathBuf::from(row["path"].as_str().expect("path")))
        .collect();
    assert_eq!(
        removed,
        BTreeSet::from([
            trash.join("files/project/inner.txt"),
            trash.join("files/project"),
            trash.join("info/project.trashinfo"),
        ]),
        "the ledger must name the child, the payload and the record"
    );
}

#[test]
fn clean_dry_run_counts_the_trash_and_removes_nothing() {
    let home = home();
    write(home.path(), ".local/share/Trash/files/notes.txt", "body");
    write(
        home.path(),
        ".local/share/Trash/info/notes.txt.trashinfo",
        "[Trash Info]\nPath=/tmp/notes.txt\nDeletionDate=2026-01-01T00:00:00\n",
    );

    let before = snapshot(home.path());
    let output = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "user-essentials"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert_eq!(
        snapshot(home.path()),
        before,
        "a preview may not touch the trash"
    );

    let report: serde_json::Value =
        serde_json::from_str(&output.stdout).expect("one JSON document");
    let row = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|row| row["id"] == "user.trash")
        .expect("the trash rule is part of the preview");
    assert_eq!(row["items"], 2, "payload and record are two items: {row}");
    assert_eq!(row["status"], "planned", "{row}");
}

#[test]
fn a_section_limited_run_does_not_widen_the_blanket_cache_sweep() {
    // The residual sweep keeps away from every root the catalog names, and that
    // set is the whole catalog rather than the selected sections. It used to be
    // built from the selection, so `--only user-essentials` handed the blanket
    // sweep the roots of every other section: a bare `clean` left
    // `~/.cache/spotify` alone because `app.spotify.cache` claims it, while the
    // section-limited run planned the whole directory.
    //
    // The other entries are either on the `exclude` list or a root a rule
    // claims without deleting: `lutris` is the parent of its rule's root, so
    // the claim covers only the `installer/` child and the tokens beside it
    // would still be reachable, and `puppeteer` is a report-only rule, which
    // claims its root even though it never plans a deletion.
    let home = home();
    for (relative, body) in [
        (".cache/spotify/component_crx_cache/blob", "cache"),
        (".cache/lutris/.gog.token", "token"),
        (".cache/lutris/installer/game.exe", "installer"),
        (".cache/mesa_shader_cache/blob", "shader"),
        (".cache/puppeteer/chrome/linux-131/chrome", "browser"),
        (".cache/unknown-app/blob", "cache"),
    ] {
        write(home.path(), relative, body);
        age(&home.path().join(relative), 30);
    }
    for directory in [
        ".cache",
        ".cache/spotify",
        ".cache/spotify/component_crx_cache",
        ".cache/lutris",
        ".cache/lutris/installer",
        ".cache/puppeteer",
        ".cache/puppeteer/chrome",
        ".cache/puppeteer/chrome/linux-131",
        ".cache/unknown-app",
    ] {
        age(&home.path().join(directory), 30);
    }

    let output = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "user-essentials"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value =
        serde_json::from_str(&output.stdout).expect("one JSON document");
    let residual = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|row| row["id"] == "user.cache.residual")
        .expect("the residual sweep is part of the section");

    // The unknown app directory and the file in it. Everything else is either
    // claimed by a rule in another section or named in `exclude`.
    assert_eq!(residual["items"], 2, "{residual}");
    assert!(home
        .path()
        .join(".cache/spotify/component_crx_cache")
        .exists());
    assert!(home.path().join(".cache/lutris/.gog.token").exists());
    assert!(home.path().join(".cache/mesa_shader_cache/blob").exists());
    assert!(home
        .path()
        .join(".cache/puppeteer/chrome/linux-131/chrome")
        .exists());
}

#[test]
fn a_versioned_cache_directory_is_found_by_the_builtin_rule() {
    // Android Studio names its cache after the version, so the rule root is a
    // pattern. The directory beside it is not part of the pattern and stays.
    let home = home();
    write(
        home.path(),
        ".cache/Google/AndroidStudio2024.2/caches/blob",
        "index",
    );
    write(home.path(), ".cache/Google/Other/blob", "not ours");

    let preview = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "dev-tools"],
    );
    assert_eq!(preview.code, Some(0), "stderr: {}", preview.stderr);
    let report: serde_json::Value =
        serde_json::from_str(&preview.stdout).expect("one JSON document");
    let row = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|row| row["id"] == "dev.android-studio.cache")
        .expect("the versioned rule is part of the section");
    assert_eq!(
        row["bytes"], row["scanned_bytes"],
        "a rule that plans everything below its roots must not count a root twice: {row}"
    );

    let output = run_in(home.path(), &["clean", "--yes", "--only", "dev-tools"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        !home
            .path()
            .join(".cache/Google/AndroidStudio2024.2/caches/blob")
            .exists(),
        "the matched version directory must be emptied"
    );
    assert!(
        !home
            .path()
            .join(".cache/Google/AndroidStudio2024.2/caches")
            .exists(),
        "the cache subtree must be removed, not only its file"
    );
    assert!(
        home.path().join(".cache/Google/Other/blob").exists(),
        "the pattern must not reach a sibling"
    );
}

#[test]
fn a_downloaded_browser_build_is_reported_and_never_planned() {
    // A browser binary is fetched, not rebuilt, and its mtime says nothing about
    // use: the tree is read and never rewritten, so `dir-sweep` with
    // `keep_days = 0` removed it on every `clean`, including one run minutes
    // after the user last launched it. The rule reports the size instead, and
    // the blanket sweep must not take what the named rule leaves alone.
    let home = home();
    write(
        home.path(),
        ".cache/puppeteer/chrome/linux-131/chrome",
        "browser",
    );
    age(
        &home.path().join(".cache/puppeteer/chrome/linux-131/chrome"),
        30,
    );

    let output = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "dev-tools"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value =
        serde_json::from_str(&output.stdout).expect("one JSON document");
    let row = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|row| row["id"] == "dev.puppeteer.cache")
        .expect("the rule is part of the section");
    assert_eq!(row["status"], "report_only", "{row}");
    assert_eq!(row["items"], 0, "a reported entry is never planned: {row}");
    assert!(
        row["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("never deleted"),
        "the row has to say the number is a measurement: {row}"
    );

    let output = run_in(home.path(), &["clean", "--yes", "--only", "dev-tools"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        home.path()
            .join(".cache/puppeteer/chrome/linux-131/chrome")
            .exists(),
        "a report-only rule deletes nothing"
    );
}

#[test]
fn a_file_pattern_row_counts_only_the_links_it_would_have_taken() {
    // A `file-pattern` walk of the home directory passes thousands of symlinks
    // on its way to `Thumbs.db`. Recording each one as "left alone" made the row
    // read as if the rule had found hundreds of near misses, so the count is
    // narrowed to the entries the pattern would have selected.
    let home = home();
    for name in ["desktop.ini", "unrelated-link"] {
        std::os::unix::fs::symlink("/etc/passwd", home.path().join(name)).expect("symlink");
    }

    let output = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "user-essentials"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value =
        serde_json::from_str(&output.stdout).expect("one JSON document");
    let row = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|row| row["id"] == "user.windows-metadata")
        .expect("the rule is part of the section");
    assert_eq!(row["status"], "empty", "{row}");
    assert_eq!(
        row["detail"], "left alone: 1 symlink",
        "only the link the pattern would have taken is a near miss: {row}"
    );
}

#[test]
fn a_flatpak_cache_is_aged_but_its_data_directory_is_not() {
    let home = home();
    write(
        home.path(),
        ".var/app/com.example.App/cache/stale/blob",
        "stale cache",
    );
    write(
        home.path(),
        ".var/app/com.example.App/data/keep",
        "app data",
    );
    age(
        &home
            .path()
            .join(".var/app/com.example.App/cache/stale/blob"),
        60,
    );
    age(
        &home.path().join(".var/app/com.example.App/cache/stale"),
        60,
    );

    let output = run_in(home.path(), &["clean", "--yes", "--only", "app-caches"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        !home
            .path()
            .join(".var/app/com.example.App/cache/stale")
            .exists(),
        "the stale cache subtree must be removed"
    );
    assert!(
        home.path()
            .join(".var/app/com.example.App/data/keep")
            .exists(),
        "the pattern names `cache`, never `data`"
    );
}

#[test]
fn clean_leaves_the_paths_the_ignore_file_protects() {
    let home = home();
    let kept = firefox_cache(home.path());
    let taken = home
        .path()
        .join(".cache/mozilla/firefox/profile/cache2/entries/other");
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "protected body",
    );
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/other",
        "ordinary cache body",
    );
    write(
        home.path(),
        ".config/sweep/ignore",
        "# my own cache\n.cache/mozilla/firefox/profile/cache2/entries/blob\n",
    );

    let output = run_in(home.path(), &["clean", "--yes", "--only", "browsers"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);

    assert!(kept.exists(), "an ignored path is never removed");
    assert!(!taken.exists(), "its sibling is not protected");

    let rows = log_rows(home.path());
    assert!(
        rows.iter()
            .all(|row| Path::new(row["path"].as_str().expect("path")) != kept),
        "the ledger must not name a protected path"
    );
    assert!(
        output.stdout.contains("left alone by your ignore file"),
        "the summary must confirm the protection took effect:\n{}",
        output.stdout
    );
}

#[test]
fn a_tilde_ignore_line_names_one_path_not_every_name_match() {
    let home = home();
    // A cache directory whose name is the one the ignore line uses. `~/work`
    // names `$HOME/work`, so this one is swept like any other cache entry.
    let same_name = home
        .path()
        .join(".cache/mozilla/firefox/profile/cache2/entries/work");
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/work/blob",
        "ordinary cache body",
    );
    write(home.path(), "work/notes.txt", "mine");
    write(home.path(), ".config/sweep/ignore", "~/work\n");

    let output = run_in(home.path(), &["clean", "--yes", "--only", "browsers"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);

    assert!(
        !same_name.exists(),
        "`~/work` is a path, not a name match at any depth:\n{}",
        output.stdout
    );
    assert!(
        home.path().join("work/notes.txt").exists(),
        "the directory the line names is untouched"
    );
}

#[test]
fn a_malformed_ignore_file_refuses_the_run_and_names_the_line() {
    let home = home();
    let blob = firefox_cache(home.path());
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );
    write(home.path(), ".config/sweep/ignore", "~/.cache/\n");

    let output = run_in(home.path(), &["clean", "--yes", "--only", "browsers"]);
    assert_eq!(output.code, Some(3), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains(".config/sweep/ignore:1"),
        "the message must name the file and the line:\n{}",
        output.stderr
    );
    assert!(
        output.stderr.contains("ends with `/`"),
        "the message must name the cause:\n{}",
        output.stderr
    );
    assert!(
        output.stderr.contains("nothing was planned"),
        "the message must say nothing happened:\n{}",
        output.stderr
    );
    assert!(blob.exists(), "a refused run removes nothing");
    assert!(
        !home
            .path()
            .join(".local/state/sweep/operations.jsonl")
            .exists(),
        "a refused run writes no ledger"
    );
}

#[test]
fn clean_yes_removes_only_planned_paths_and_logs_them() {
    let home = home();
    let blob = firefox_cache(home.path());
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );
    // Profile data sits outside the cache root; a cache sweep must not see it.
    write(
        home.path(),
        ".mozilla/firefox/profile/bookmarks.sqlite",
        "precious",
    );

    let before = snapshot(home.path());
    let output = run_in(home.path(), &["clean", "--yes", "--only", "browsers"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("applying the plan"),
        "the header must state the mode:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("operations.jsonl"),
        "the report must name the log it wrote:\n{}",
        output.stdout
    );

    assert!(!blob.exists(), "the planned file must be gone");
    assert!(
        home.path()
            .join(".mozilla/firefox/profile/bookmarks.sqlite")
            .exists(),
        "profile data is not a cache"
    );
    assert!(
        home.path().join(".cache/mozilla/firefox").exists(),
        "a dir-sweep root stays; only its entries go"
    );

    let after = snapshot(home.path());
    let gone: BTreeSet<PathBuf> = before.difference(&after).cloned().collect();
    assert!(!gone.is_empty(), "the run must have removed something");

    let rows = log_rows(home.path());
    assert!(!rows.is_empty(), "an applied run must log every decision");
    let mut removed = BTreeSet::new();
    for row in &rows {
        assert_eq!(row["cmd"], "clean");
        assert_eq!(
            row["session"].as_str().map(|s| s.starts_with("clean-")),
            Some(true),
            "the session is named after the command: {row}"
        );
        assert!(
            matches!(
                row["action"].as_str(),
                Some("REMOVED") | Some("SKIPPED") | Some("FAILED")
            ),
            "an applied run never writes WOULD_REMOVE: {row}"
        );
        if row["action"] == "REMOVED" {
            removed.insert(PathBuf::from(row["path"].as_str().expect("path")));
        }
    }
    assert_eq!(
        gone, removed,
        "every path that vanished must have one REMOVED row, and nothing else"
    );
    assert!(
        removed.contains(&blob),
        "the cache blob must be in the ledger: {removed:?}"
    );
}

#[test]
fn clean_yes_with_nothing_to_plan_exits_zero_and_writes_no_log() {
    let home = home();
    // Scoped to a section the fixture leaves empty. A bare run on a machine with
    // system caches does have something to plan, so "nothing to remove" is a
    // property of the chosen section, not of the host.
    let output = run_in(
        home.path(),
        &["clean", "--yes", "--only", "user-essentials"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("Nothing to remove"),
        "an empty plan needs no confirmation:\n{}",
        output.stdout
    );
    assert!(
        !home.path().join(".local/state/sweep").exists(),
        "a run that removed nothing must not create a log for it"
    );
}

#[test]
fn a_versions_rule_keeps_the_launcher_target_and_plans_the_rest() {
    let (home, root, launcher) = versions_home(&["2.1.317", "2.1.318", "2.1.319"]);
    std::os::unix::fs::symlink(root.join("2.1.319"), &launcher).expect("symlink");
    let before = snapshot(home.path());

    let dry = run_in(
        home.path(),
        &["clean", "--dry-run", "--only", "dev-tools", "--json"],
    );
    assert_eq!(dry.code, Some(0), "stderr: {}", dry.stderr);
    let report: serde_json::Value = serde_json::from_str(&dry.stdout).expect("json");
    let rule = version_rule(&report, "dev.claude.versions");
    assert_eq!(rule["status"], "planned", "{rule}");
    assert_eq!(rule["items"], 2, "{rule}");
    assert_eq!(
        rule["bytes"].as_u64().expect("bytes"),
        accounted(&root.join("2.1.317")) + accounted(&root.join("2.1.318")),
        "the size must be the sum of every entry the rule plans, not the last one: {rule}"
    );
    assert!(
        rule["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("keeping the newest 1 and the launcher target"),
        "the detail must say what was kept and why: {rule}"
    );
    assert_eq!(
        before,
        snapshot(home.path()),
        "a dry run must not create, remove or rewrite anything below HOME"
    );

    let applied = run_in(home.path(), &["clean", "--yes", "--only", "dev-tools"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);
    for gone in ["2.1.317", "2.1.318"] {
        assert!(
            !root.join(gone).exists(),
            "the old release must be gone: {gone}"
        );
    }
    assert!(root.join("2.1.319").exists(), "the launcher target stays");
    assert_eq!(
        std::fs::read_link(&launcher).expect("the launcher is still a link"),
        root.join("2.1.319"),
        "the launcher must not be rewritten"
    );

    let rows = log_rows(home.path());
    let removed: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|row| row["rule"] == "dev.claude.versions")
        .collect();
    assert_eq!(removed.len(), 2, "one row per removed entry: {rows:?}");
    assert!(removed.iter().all(|row| row["action"] == "REMOVED"));
}

#[test]
fn a_versions_rule_without_a_launcher_plans_nothing() {
    let (home, root, _launcher) = versions_home(&["2.1.317", "2.1.319"]);
    let before = snapshot(home.path());

    let dry = run_in(
        home.path(),
        &["clean", "--dry-run", "--only", "dev-tools", "--json"],
    );
    assert_eq!(dry.code, Some(0), "stderr: {}", dry.stderr);
    let report: serde_json::Value = serde_json::from_str(&dry.stdout).expect("json");
    let rule = version_rule(&report, "dev.claude.versions");
    assert_eq!(rule["status"], "keep_link_unknown", "{rule}");
    assert_eq!(rule["items"], 0, "{rule}");
    assert_eq!(rule["bytes"], 0, "{rule}");
    assert!(
        rule["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("does not exist"),
        "the detail must name the cause: {rule}"
    );

    let applied = run_in(home.path(), &["clean", "--yes", "--only", "dev-tools"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);
    assert!(
        root.join("2.1.317").exists(),
        "without a launcher the live version is unknown, so nothing is removed"
    );
    assert_eq!(before, snapshot(home.path()), "the run changed nothing");
}

#[test]
fn a_version_tree_holding_an_ignored_path_is_left_whole() {
    let (home, root, launcher) = versions_home(&[]);
    for name in ["2026.09.26-dd393fe", "2026.10.01-e373342"] {
        let dir = root.join(name);
        std::fs::create_dir_all(dir.join("bin")).expect("mkdir");
        write_blob(&dir.join("bin/cursor-agent"));
        age_file(&dir.join("bin/cursor-agent"), 90);
        age_file(&dir, 90);
    }
    std::os::unix::fs::symlink(root.join("2026.10.01-e373342"), &launcher).expect("symlink");
    write(
        home.path(),
        ".config/sweep/ignore",
        ".local/share/claude/versions/2026.09.26-dd393fe/bin/cursor-agent\n",
    );

    let dry = run_in(
        home.path(),
        &["clean", "--dry-run", "--only", "dev-tools", "--json"],
    );
    assert_eq!(dry.code, Some(0), "stderr: {}", dry.stderr);
    let report: serde_json::Value = serde_json::from_str(&dry.stdout).expect("json");
    let rule = version_rule(&report, "dev.claude.versions");
    assert_eq!(rule["items"], 0, "{rule}");
    assert!(
        rule["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("a path your ignore file protects is inside them"),
        "half a build is worse than a whole one: {rule}"
    );
    assert!(
        root.join("2026.09.26-dd393fe/bin/cursor-agent").exists(),
        "the protected path must survive"
    );
}

#[test]
fn a_bare_run_leaves_model_caches_alone_and_says_how_to_review_them() {
    let home = home();
    let (_, used, orphan, incomplete) = hub_cache(home.path());

    let output = run_in(home.path(), &["clean", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");

    let section = report["sections"]
        .as_array()
        .expect("sections")
        .iter()
        .find(|section| section["section"] == "model-caches")
        .expect("model-caches is listed even when it is skipped");
    assert_eq!(
        section["items"], 0,
        "an opt-in section must not be scanned in a bare run: {section}"
    );

    let rules = report["rules"].as_array().expect("rules");
    let hub = rules
        .iter()
        .find(|run| run["id"] == "model.huggingface.hub")
        .expect("the hub rule is listed");
    assert_eq!(hub["status"], "opt_in", "{hub}");
    assert!(
        hub["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("--only model-caches"),
        "the skip must say how to review the section: {hub}"
    );

    let notes = report["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .filter_map(|note| note.as_str())
        .collect::<Vec<_>>();
    assert!(
        notes.iter().any(|note| note.contains("model-caches")
            && note.contains("not scanned")
            && !note.contains("0 B")),
        "the note must say the section was not scanned, never that it is empty: {notes:?}"
    );

    for path in [&used, &orphan, &incomplete] {
        assert!(path.exists(), "a bare run must not touch the hub: {path:?}");
    }
}

#[test]
fn only_model_caches_plans_the_orphans_and_keeps_everything_a_snapshot_links() {
    let home = home();
    let (root, used, orphan, incomplete) = hub_cache(home.path());

    let preview = run_in(
        home.path(),
        &["clean", "--only", "model-caches", "--dry-run", "--json"],
    );
    assert_eq!(preview.code, Some(0), "stderr: {}", preview.stderr);
    let preview: serde_json::Value = serde_json::from_str(&preview.stdout).expect("one document");
    assert_eq!(
        preview["totals"]["items"], 2,
        "only the orphan and the abandoned download are planned: {preview}"
    );

    let rules = preview["rules"].as_array().expect("rules");
    assert_eq!(
        rules.len(),
        3,
        "naming the section must not widen the run to other sections: {preview}"
    );

    let applied = run_in(home.path(), &["clean", "--yes", "--only", "model-caches"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);

    assert!(!orphan.exists(), "the unreferenced blob is a leftover");
    assert!(!incomplete.exists(), "an abandoned download is a leftover");
    assert!(used.exists(), "a blob a snapshot links to is the model");
    assert!(
        root.join("snapshots/deadbee/config.json").exists(),
        "the snapshot entry is never deleted"
    );
    assert!(
        !std::fs::read(root.join("snapshots/deadbee/config.json"))
            .expect("the surviving link must resolve")
            .is_empty(),
        "the snapshot must still read after the sweep"
    );
    assert!(
        root.join("refs/main").exists(),
        "refs are the record of what is installed"
    );

    let removed: BTreeSet<PathBuf> = log_rows(home.path())
        .iter()
        .filter(|row| row["action"] == "REMOVED")
        .map(|row| PathBuf::from(row["path"].as_str().expect("path")))
        .collect();
    assert_eq!(
        removed,
        BTreeSet::from([orphan, incomplete]),
        "the ledger must name exactly the two leftovers"
    );
}

#[test]
fn a_repository_whose_snapshots_cannot_be_read_is_preserved_whole() {
    let home = home();
    let (_, _, orphan, incomplete) = hub_cache(home.path());
    let snapshots = home
        .path()
        .join(".cache/huggingface/hub/models--org--name/snapshots");
    std::fs::remove_dir_all(&snapshots).expect("remove");
    // A file where the snapshot directory belongs: reading it fails, and a
    // failed read must never be taken as "nothing is referenced".
    write(
        home.path(),
        ".cache/huggingface/hub/models--org--name/snapshots",
        "not a directory",
    );

    let output = run_in(
        home.path(),
        &["clean", "--only", "model-caches", "--dry-run", "--json"],
    );
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    assert_eq!(
        report["totals"]["items"], 0,
        "an unreadable snapshot tree must preserve the repository: {report}"
    );

    let hub = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|run| run["id"] == "model.huggingface.hub")
        .expect("the hub rule is listed")
        .clone();
    assert!(
        hub["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("preserved"),
        "the report must say the repository was kept and why: {hub}"
    );
    let notes = report["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .filter_map(|note| note.as_str())
        .collect::<Vec<_>>();
    assert!(
        notes
            .iter()
            .any(|note| note.contains("preserved") && note.contains("models--org--name")),
        "preserving a repository is a summary fact, not a `-v` detail: {notes:?}"
    );
    assert!(
        orphan.exists() && incomplete.exists(),
        "nothing was removed"
    );
}

#[test]
fn yes_with_dry_run_is_a_usage_error() {
    let home = home();
    let output = run_in(home.path(), &["clean", "--dry-run", "--yes"]);
    assert_eq!(
        output.code,
        Some(2),
        "two contradictory modes are a usage error; stderr: {}",
        output.stderr
    );
    assert!(
        output.stderr.contains("--dry-run") || output.stderr.contains("--yes"),
        "the error must name the conflicting flags: {:?}",
        output.stderr
    );
}

#[test]
fn clean_dry_run_plans_a_real_target_and_writes_nothing() {
    let home = home();
    let blob = home
        .path()
        .join(".cache/mozilla/firefox/profile/cache2/entries/blob");
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );
    let before = snapshot(home.path());

    let output = run_in(home.path(), &["clean", "--dry-run", "--only", "browsers"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("dry run, nothing is deleted"),
        "the header must state the mode:\n{}",
        output.stdout
    );
    // The plan must not be empty, or "writes nothing" below would prove nothing:
    // the firefox rule deletes immediately and its root exists.
    assert!(
        output.stdout.contains("would be removed permanently"),
        "the fixture should be plannable:\n{}",
        output.stdout
    );

    let after = snapshot(home.path());
    assert_eq!(
        before, after,
        "a dry run must not create, remove or move anything below HOME"
    );
    assert!(blob.exists(), "the planned file is still there");
    assert!(
        !home.path().join(".local/state/sweep").exists(),
        "a dry run must not create the state directory"
    );
}

#[test]
fn clean_dry_run_json_is_one_document_with_a_repeatable_plan_hash() {
    let home = home();
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );

    let first = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "browsers"],
    );
    let second = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "browsers"],
    );
    assert_eq!(first.code, Some(0), "stderr: {}", first.stderr);
    assert_eq!(second.code, Some(0), "stderr: {}", second.stderr);

    let first: serde_json::Value = serde_json::from_str(&first.stdout).expect("one document");
    let second: serde_json::Value = serde_json::from_str(&second.stdout).expect("one document");
    assert_eq!(first["mode"], "dry-run");
    let hash = first["plan_hash"].as_str().expect("plan_hash");
    assert_eq!(hash.len(), 16, "the hash is 64 bits, hex encoded: {hash}");
    assert_eq!(
        first["plan_hash"], second["plan_hash"],
        "the same tree must produce the same plan identity"
    );
    assert!(
        first["totals"]["items"].as_u64().unwrap_or(0) > 0,
        "the fixture must plan something: {first}"
    );
    assert!(
        !first["rules"].as_array().expect("rules").is_empty(),
        "the per-rule section is the point of the report"
    );
}

#[test]
fn expected_plan_blocks_a_changed_tree_and_accepts_a_fresh_preview() {
    let home = home();
    let root = ".cache/mozilla/firefox/profile/cache2/entries";
    let first = format!("{root}/first");
    let second = format!("{root}/second");
    write(home.path(), &first, "first cache entry");

    let preview = || {
        let output = run_in(
            home.path(),
            &["clean", "--dry-run", "--json", "--only", "browsers"],
        );
        assert_eq!(output.code, Some(0), "{}", output.stderr);
        let report: serde_json::Value = serde_json::from_str(&output.stdout).unwrap();
        report["plan_hash"].as_str().unwrap().to_owned()
    };
    let apply = |expected: &str| {
        run_in(
            home.path(),
            &[
                "clean",
                "--only",
                "browsers",
                "--expect-plan",
                expected,
                "--yes",
            ],
        )
    };

    let stale = preview();
    write(home.path(), &second, "second cache entry");
    let refused = apply(&stale);
    assert_eq!(refused.code, Some(6), "{}", refused.stderr);
    assert!(refused.stderr.contains("plan hash mismatch"));
    assert!(home.path().join(&first).exists());
    assert!(home.path().join(&second).exists());
    assert!(!home.path().join(".local/state/sweep").exists());

    let applied = apply(&preview());
    assert_eq!(applied.code, Some(0), "{}", applied.stderr);
    assert!(!home.path().join(first).exists());
    assert!(!home.path().join(second).exists());
}

#[test]
fn only_restricts_the_run_to_the_named_sections() {
    let home = home();
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );

    let output = run_in(home.path(), &["clean", "--dry-run", "--only", "dev-tools"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("dev-tools"),
        "the selected section must still be reported:\n{}",
        output.stdout
    );
    assert!(
        !output.stdout.contains("browsers"),
        "`--only` must not scan or report another section:\n{}",
        output.stdout
    );
    assert!(
        !output.stdout.contains("would be removed permanently"),
        "the fixture target belongs to browsers, so dev-tools plans nothing:\n{}",
        output.stdout
    );
}

// ------------------------------------------------------------ installer ---

#[test]
fn installer_takes_archives_from_downloads_and_leaves_the_rest() {
    let home = home();
    for relative in [
        "Downloads/pkg.pkg.tar.zst",
        "Downloads/arch/linux.iso",
        "Downloads/fresh.deb",
        "Downloads/source.zip",
        "Downloads/tool.exe",
        "Downloads/sub/deep/too-deep.rpm",
        "Documents/vm.iso",
    ] {
        write(home.path(), relative, "payload");
    }
    // Everything is old except the package fetched two days ago: it may be the
    // copy the user is about to install.
    for relative in [
        "Downloads/pkg.pkg.tar.zst",
        "Downloads/arch/linux.iso",
        "Downloads/source.zip",
        "Downloads/tool.exe",
        "Downloads/sub/deep/too-deep.rpm",
        "Documents/vm.iso",
    ] {
        let path = home.path().join(relative);
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(60 * 86_400);
        std::fs::File::options()
            .read(true)
            .open(&path)
            .expect("open")
            .set_times(std::fs::FileTimes::new().set_modified(when))
            .expect("set mtime");
    }
    let before = snapshot(home.path());

    let dry = run_in(home.path(), &["installer", "--dry-run"]);
    assert_eq!(dry.code, Some(0), "stderr: {}", dry.stderr);
    assert!(
        dry.stdout
            .contains("sweep installer — dry run, nothing is deleted"),
        "the header must name the command:\n{}",
        dry.stdout
    );
    assert_eq!(before, snapshot(home.path()), "a dry run writes nothing");

    let applied = run_in(home.path(), &["installer", "--yes"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);

    for gone in ["Downloads/pkg.pkg.tar.zst", "Downloads/arch/linux.iso"] {
        assert!(
            !home.path().join(gone).exists(),
            "the installer archive must be gone: {gone}"
        );
    }
    for kept in [
        "Downloads/fresh.deb",
        "Downloads/source.zip",
        "Downloads/tool.exe",
        "Downloads/sub/deep/too-deep.rpm",
        "Documents/vm.iso",
    ] {
        assert!(
            home.path().join(kept).exists(),
            "neither a recent download, an archive, nor a file outside Downloads is an installer: {kept}"
        );
    }

    let rows = log_rows(home.path());
    assert!(!rows.is_empty(), "an applied installer run must be logged");
    for row in &rows {
        assert_eq!(
            row["cmd"], "installer",
            "the log must name the command: {row}"
        );
        assert!(
            row["session"]
                .as_str()
                .unwrap_or_default()
                .starts_with("installer-"),
            "the session separates installer rows from clean rows: {row}"
        );
    }
}

#[test]
fn installer_reads_the_configured_downloads_directory() {
    // The directory name is locale-dependent - `~/İndirilenler` on this machine's
    // locale, `~/Downloads` on an English one - so the rule reads
    // `XDG_DOWNLOAD_DIR` instead of assuming the English name. Before this, a
    // machine whose browser downloads elsewhere got an empty preview.
    let home = home();
    write(
        home.path(),
        ".config/user-dirs.dirs",
        "# written by xdg-user-dirs-update\nXDG_DOWNLOAD_DIR=\"$HOME/İndirilenler\"\n",
    );
    write(home.path(), "İndirilenler/arch/linux.iso", "payload");
    write(home.path(), "Downloads/other.iso", "payload");
    age_file(&home.path().join("İndirilenler/arch/linux.iso"), 60);
    age_file(&home.path().join("Downloads/other.iso"), 60);

    let dry = run_in(home.path(), &["installer", "--dry-run", "--json"]);
    assert_eq!(dry.code, Some(0), "stderr: {}", dry.stderr);
    let report: serde_json::Value = serde_json::from_str(&dry.stdout).expect("one document");
    let rule = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|run| run["id"] == "installer.downloads")
        .expect("the installer rule is listed");
    assert_eq!(
        rule["items"], 1,
        "only the configured directory is read: {rule}"
    );

    let applied = run_in(home.path(), &["installer", "--yes"]);
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);
    assert!(
        !home.path().join("İndirilenler/arch/linux.iso").exists(),
        "the configured directory is where the installer was found"
    );
    assert!(
        home.path().join("Downloads/other.iso").exists(),
        "the setting replaces `~/Downloads`; it does not add a second root"
    );
}

#[test]
fn a_bare_clean_names_installer_instead_of_sweeping_downloads() {
    let home = home();
    write(home.path(), "Downloads/pkg.pkg.tar.zst", "payload");

    let output = run_in(home.path(), &["clean", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let rule = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|run| run["id"] == "installer.downloads")
        .expect("the rule is listed even when another command owns it");
    assert_eq!(rule["status"], "command_scoped", "{rule}");
    assert!(
        rule["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("sweep installer"),
        "the skip must name the command to run: {rule}"
    );
    assert!(
        home.path().join("Downloads/pkg.pkg.tar.zst").exists(),
        "a bare clean must not touch Downloads"
    );
}

#[test]
fn a_bare_clean_names_purge_instead_of_walking_projects() {
    let home = project_home();

    let output = run_in(home.path(), &["clean", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");

    let rule = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|run| run["id"] == "project.artifacts.sources")
        .expect("the rule is listed even when another command owns it");
    assert_eq!(
        rule["status"], "command_scoped",
        "a bare clean must say whose section this is: {rule}"
    );
    assert!(
        rule["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("sweep purge"),
        "the skip must name the command to run: {rule}"
    );
    assert!(
        home.path()
            .join("web/node_modules/left-pad/index.js")
            .exists(),
        "a bare clean must not walk project directories"
    );
}

#[test]
fn history_reads_back_what_clean_wrote() {
    let home = home();
    let blob = firefox_cache(home.path());
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );
    let clean = run_in(home.path(), &["clean", "--yes"]);
    assert_eq!(clean.code, Some(0), "stderr: {}", clean.stderr);

    let before = snapshot(home.path());
    let output = run_in(home.path(), &["history"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(output.stdout.contains("clean"), "\n{}", output.stdout);
    assert!(output.stdout.contains("removed"), "\n{}", output.stdout);
    assert!(
        output.stdout.contains("operations.jsonl"),
        "the summary names the log it read:\n{}",
        output.stdout
    );
    assert_eq!(snapshot(home.path()), before, "history is read-only");

    let json = run_in(home.path(), &["history", "--json"]);
    assert_eq!(json.code, Some(0), "stderr: {}", json.stderr);
    let report: serde_json::Value = serde_json::from_str(&json.stdout).expect("one document");
    let sessions = report["sessions"].as_array().expect("sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["command"], "clean");
    assert!(sessions[0]["counts"]["removed"].as_u64().unwrap_or(0) >= 1);
    assert!(report["log"]["rows"].as_u64().unwrap_or(0) >= 1);
    assert!(!blob.exists(), "the fixture really was removed");
}

#[test]
fn yes_with_dry_run_is_a_usage_error_for_optimize_too() {
    let home = home();
    let output = run_in(home.path(), &["optimize", "--yes", "--dry-run"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
}

#[test]
fn yes_with_dry_run_is_a_usage_error_for_uninstall_too() {
    let stub = Pacman::new();
    let output = stub.run(&["uninstall", "firefox", "--yes", "--dry-run"]);
    assert_eq!(output.code, Some(2), "stderr: {}", output.stderr);
}
