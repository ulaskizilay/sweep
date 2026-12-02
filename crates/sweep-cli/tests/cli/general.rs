use std::process::Command;

use crate::common::*;

#[test]
fn version_goes_to_stdout_and_exits_zero() {
    let output = run(&["--version"]);
    assert_eq!(output.code, Some(0));
    assert!(
        output.stdout.contains("sweep"),
        "stdout: {:?}",
        output.stdout
    );
    assert!(output.stderr.is_empty(), "stderr: {:?}", output.stderr);
}

#[test]
fn help_lists_the_command_surface() {
    let output = run(&["--help"]);
    assert_eq!(output.code, Some(0));
    for command in ["doctor", "rules", "clean"] {
        assert!(
            output.stdout.contains(command),
            "`{command}` is missing from the command list:\n{}",
            output.stdout
        );
    }
    assert!(
        output.stdout.contains("Arch Linux"),
        "the help text must say what this is for:\n{}",
        output.stdout
    );
}

#[test]
fn doctor_human_output_is_stable_and_parseable() {
    let output = run(&["doctor"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(output.stdout.starts_with("sweep "), "{}", output.stdout);
    assert!(output.stdout.contains("protected roots"));
    // `--json` must stay a pure document on stdout, so human output must not be
    // mixed into it either.
    assert!(
        !output.stdout.lines().any(|line| line.trim().is_empty()),
        "doctor must not emit blank lines:\n{}",
        output.stdout
    );
}

#[test]
fn doctor_json_is_a_single_parseable_document() {
    let output = run(&["doctor", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let value: serde_json::Value =
        serde_json::from_str(&output.stdout).expect("stdout must be one JSON document");

    for key in [
        "version",
        "uid",
        "running_as_root",
        "openat2",
        "xdg",
        "mounts",
        "protected_roots",
        "open_handles",
        "state_writable",
    ] {
        assert!(value.get(key).is_some(), "missing {key} in {value:#}");
    }
    assert!(
        !value["mounts"].as_array().expect("array").is_empty(),
        "a machine with no visible mounts is not a working machine"
    );
}

#[test]
fn doctor_writes_nothing_to_stdout_on_stderr_warnings() {
    // Verbose logging goes to stderr, so `--json | jq` never breaks.
    let output = run(&["-vv", "doctor", "--json"]);
    assert_eq!(output.code, Some(0));
    serde_json::from_str::<serde_json::Value>(&output.stdout)
        .expect("verbose logging must not pollute stdout");
}

#[test]
fn doctor_reports_the_real_effective_uid() {
    // No `libc` in a test crate: ask the system the same way a user would.
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_string())
        .expect("`id -u` must work on Linux");

    let output = run(&["doctor", "--json"]);
    let value: serde_json::Value = serde_json::from_str(&output.stdout).expect("json");
    assert_eq!(
        value["uid"].as_u64().map(|uid| uid.to_string()),
        Some(uid),
        "the report must name the uid it actually used"
    );
    assert_eq!(
        value["running_as_root"],
        value["uid"] == 0,
        "the root flag must be derived from the uid, not hard-coded"
    );
}

#[test]
fn root_invocation_is_refused_with_exit_78() {
    // CI runs unprivileged, so the only way to exercise the refusal end to end
    // is to actually be uid 0. When the suite runs as root this asserts the
    // refusal; otherwise it asserts the ordinary path. The refusal *logic* is
    // unit-tested in `main.rs` against a literal uid 0, which is the part that
    // can otherwise rot unnoticed.
    let is_root = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim() == "0")
        .unwrap_or(false);

    if is_root {
        let refused = run(&["doctor", "--json"]);
        assert_eq!(refused.code, Some(78), "root must be refused with 78");
        assert!(
            refused.stderr.contains("refusing to run as root"),
            "the refusal must say why: {:?}",
            refused.stderr
        );
        assert!(
            refused.stdout.is_empty(),
            "a refused run must not emit a report: {:?}",
            refused.stdout
        );
        return;
    }

    let json = run(&["doctor", "--json"]);
    assert_eq!(json.code, Some(0), "stderr: {}", json.stderr);
    let value: serde_json::Value = serde_json::from_str(&json.stdout).expect("json");
    assert_eq!(
        value["running_as_root"], false,
        "an ordinary user must not be reported as root"
    );
}

#[test]
fn a_real_uid_zero_process_is_refused() {
    // `unshare -r` maps the caller to uid 0 inside a new user namespace, which is
    // the only way an unprivileged test suite can present a genuine `geteuid()
    // == 0` to the binary. Skipped where unprivileged user namespaces are
    // disabled, because that is an environment limitation and not a defect.
    let probe = Command::new("unshare")
        .args(["-r", "id", "-u"])
        .output()
        .ok();
    let uid_zero = probe
        .as_ref()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim() == "0")
        .unwrap_or(false);
    if !uid_zero {
        eprintln!("skipping: unprivileged user namespaces unavailable");
        return;
    }

    let output = Command::new("unshare")
        .arg("-r")
        .arg(env!("CARGO_BIN_EXE_sweep"))
        .args(["doctor", "--json"])
        .output()
        .expect("spawn under unshare");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(78),
        "a uid-0 process must be refused with 78; stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stderr.contains("refusing to run as root"),
        "stderr must name the cause: {stderr:?}"
    );
    assert!(
        stdout.trim().is_empty(),
        "a refused run must produce no report: {stdout:?}"
    );
}

#[test]
fn the_hidden_apply_command_is_not_in_the_help_and_refuses_a_normal_user() {
    // `clean` starts this command through run0/sudo with the plan on stdin. It
    // must stay out of the command list, and a user who types it must be told
    // what it is instead of seeing a stack of `EACCES` failures.
    let help = run(&["--help"]);
    assert!(
        !help.stdout.contains("__apply"),
        "the elevation helper is not a user command:\n{}",
        help.stdout
    );

    let output = run(&["__apply"]);
    assert_eq!(
        output.code,
        Some(78),
        "the helper must refuse a normal user the way any unsupported environment is refused; \
         stderr: {}",
        output.stderr
    );
    assert!(
        output.stderr.contains("elevation helper"),
        "the refusal must say what this command is: {:?}",
        output.stderr
    );
    assert!(
        output.stderr.contains("sweep clean"),
        "the refusal must name the command the user meant: {:?}",
        output.stderr
    );
    assert!(
        output.stdout.trim().is_empty(),
        "a refusal must not emit a reply the parent could read as a result: {:?}",
        output.stdout
    );
}

#[test]
fn clean_help_lists_the_privileged_flag() {
    let output = run(&["clean", "--help"]);
    assert_eq!(output.code, Some(0));
    assert!(
        output.stdout.contains("--privileged"),
        "the flag that sweeps the system section must be discoverable:\n{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("root-owned"),
        "the flag must say what it unlocks:\n{}",
        output.stdout
    );
}

#[test]
fn the_apply_helper_is_reachable_only_when_the_process_really_is_root() {
    // The one exception to "sweep never runs as root". Inside a user namespace
    // the binary is uid 0, so the helper must get past the guard and read a
    // request - and with stdin at EOF there is no request, which is an error
    // rather than a refusal. That is what proves the guard is about the uid and
    // not a stub that always says no.
    let probe = Command::new("unshare")
        .args(["-r", "id", "-u"])
        .output()
        .ok();
    let uid_zero = probe
        .as_ref()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim() == "0")
        .unwrap_or(false);
    if !uid_zero {
        eprintln!("skipping: unprivileged user namespaces unavailable");
        return;
    }

    let output = Command::new("unshare")
        .arg("-r")
        .arg(env!("CARGO_BIN_EXE_sweep"))
        .arg("__apply")
        .output()
        .expect("spawn under unshare");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "an empty request is a failure, not a refusal; stderr={stderr:?}"
    );
    assert!(
        stderr.contains("sweep __apply:"),
        "the error must name the command: {stderr:?}"
    );
    assert!(
        !stderr.contains("elevation helper"),
        "uid 0 is the one caller this command accepts: {stderr:?}"
    );
    assert!(
        output.stdout.is_empty(),
        "nothing was asked for, so nothing is reported"
    );
}

#[test]
fn the_child_reports_a_path_outside_the_allowlist_instead_of_removing_it() {
    // The interesting half of the boundary is what the child does with a
    // request the parent should never have sent: it answers per item rather
    // than trusting the caller, and the answer is a refusal. Run under
    // `unshare -r` because the child only starts as root; the namespace keeps
    // that from being a real privilege escalation.
    let probe = Command::new("unshare")
        .args(["-r", "id", "-u"])
        .output()
        .ok();
    let uid_zero = probe
        .as_ref()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim() == "0")
        .unwrap_or(false);
    if !uid_zero {
        eprintln!("skipping: unprivileged user namespaces unavailable");
        return;
    }

    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    let home = home();
    let victim = home.path().join("not-a-system-cache");
    std::fs::write(&victim, "payload").expect("write");
    let meta = std::fs::symlink_metadata(&victim).expect("stat");

    let request = serde_json::json!({
        "cmd": "clean",
        "session": "clean-test",
        "items": [{
            "rule": "system.man.cache",
            "path_hex": hex_path(&victim),
            "dev": meta.dev(),
            "ino": meta.ino(),
            "is_dir": false,
            "bytes": 7,
        }],
    })
    .to_string();

    let mut child = Command::new("unshare")
        .arg("-r")
        .arg(env!("CARGO_BIN_EXE_sweep"))
        .arg("__apply")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn under unshare");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(request.as_bytes())
        .expect("write the request");
    let output = child.wait_with_output().expect("wait");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "a request the child can judge is not an error; stdout={stdout:?} stderr={stderr:?}"
    );

    let reply: serde_json::Value = stdout
        .lines()
        .find(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("one JSON object per item"))
        .expect("one result for the one item");
    assert_eq!(reply["rule"], "system.man.cache");
    assert_eq!(reply["action"], "SKIPPED");
    assert_eq!(
        reply["code"], "not_in_allowed_root",
        "the child decides against its own allowlist, not the parent's: {reply}"
    );
    assert!(victim.exists(), "a refused path is still there");
}

#[test]
fn rules_list_names_every_section_and_keeps_disabled_rules_visible() {
    let home = home();
    let output = run_in(home.path(), &["rules", "list"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output.stdout.contains("sweep rules —"),
        "the header must say what this is:\n{}",
        output.stdout
    );
    for section in [
        "system",
        "user-essentials",
        "dev-tools",
        "project-artifacts",
    ] {
        assert!(
            output
                .stdout
                .lines()
                .any(|line| line.trim_start().starts_with(section)),
            "section {section} is missing from the summary:\n{}",
            output.stdout
        );
    }

    // A disabled rule stays on the list, marked as such: `list` is the review
    // surface and hiding a rule is how a stale one goes unnoticed.
    let line = output
        .stdout
        .lines()
        .find(|line| line.contains("system.coredump.report"))
        .expect("a known rule must be listed");
    assert!(
        line.contains(" off "),
        "disabled rule is not marked: {line:?}"
    );

    // A package cache has two retentions, and the column shows both: printing
    // only the version count would hide the recency floor, and printing only the
    // days would hide how many versions stay.
    let pkg = output
        .stdout
        .lines()
        .find(|line| line.contains("system.pacman.package-cache"))
        .expect("the package cache rule is part of the catalog");
    assert!(
        pkg.contains("2v/7d"),
        "a pkg-cache rule must show both retentions: {pkg:?}"
    );
}

#[test]
fn rules_list_json_is_one_document_that_agrees_with_itself() {
    let home = home();
    let output = run_in(home.path(), &["rules", "list", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let value: serde_json::Value = serde_json::from_str(&output.stdout)
        .expect("`--json` must stay a single document on stdout");

    let rules = value["rule"].as_array().expect("rule array");
    assert!(!rules.is_empty());
    assert_eq!(
        value["rules"].as_u64(),
        Some(rules.len() as u64),
        "the count and the array must describe the same catalog"
    );
    assert!(value["packs"].as_u64().unwrap_or(0) >= 1);
    let enabled = rules
        .iter()
        .filter(|rule| rule["enabled"] == serde_json::Value::Bool(true))
        .count();
    assert_eq!(value["enabled"].as_u64(), Some(enabled as u64));

    for rule in rules {
        let root = rule["resolved_root"].as_str().expect("resolved_root");
        assert!(root.starts_with('/'), "{root} is not absolute");
        assert!(
            rule["id"].as_str().unwrap_or_default().contains('.'),
            "ids are namespaced"
        );
    }
    assert!(
        rules
            .iter()
            .any(|rule| rule["enabled"] == serde_json::Value::Bool(false)),
        "root rules must stay visible while their privilege boundary is missing"
    );
}

#[test]
fn rules_verify_compiles_the_catalog() {
    let home = home();
    let output = run_in(home.path(), &["rules", "verify"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        output
            .stdout
            .contains("compile and are internally consistent"),
        "verify must say what it proved:\n{}",
        output.stdout
    );

    let json = run_in(home.path(), &["rules", "verify", "--json"]);
    assert_eq!(json.code, Some(0), "stderr: {}", json.stderr);
    let value: serde_json::Value = serde_json::from_str(&json.stdout).expect("json");
    assert_eq!(value["ok"], serde_json::Value::Bool(true));
    assert!(value["errors"].as_array().expect("errors").is_empty());
}

#[test]
fn a_broken_user_overlay_is_refused_by_rules_and_by_clean() {
    let home = home();
    write(
        home.path(),
        ".config/sweep/rules.d/10-bad.toml",
        BROKEN_OVERLAY,
    );

    let verify = run_in(home.path(), &["rules", "verify"]);
    assert_eq!(
        verify.code,
        Some(3),
        "an invalid catalog is exit 3; stderr: {}",
        verify.stderr
    );
    assert!(
        verify.stderr.contains("protected_root"),
        "the refusal must name the reason code: {:?}",
        verify.stderr
    );
    assert!(
        verify.stderr.contains("user.bad"),
        "the refusal must name the rule: {:?}",
        verify.stderr
    );
    assert!(
        verify.stderr.contains("rules.d"),
        "the refusal must say where the editable files live: {:?}",
        verify.stderr
    );

    // A script reading `--json` gets the diagnosis on stdout and the exit code,
    // not prose on stderr it would have to parse.
    let json = run_in(home.path(), &["rules", "verify", "--json"]);
    assert_eq!(json.code, Some(3));
    let value: serde_json::Value = serde_json::from_str(&json.stdout).expect("one document");
    assert_eq!(value["ok"], serde_json::Value::Bool(false));
    assert_eq!(value["errors"][0]["code"], "protected_root");
    assert_eq!(value["errors"][0]["rule"], "user.bad");

    let clean = run_in(home.path(), &["clean", "--dry-run"]);
    assert_eq!(clean.code, Some(3), "clean shares the catalog gate");
    assert!(
        clean.stderr.contains("rules verify"),
        "the refusal must name what to run next: {:?}",
        clean.stderr
    );
    assert!(
        clean.stdout.is_empty(),
        "a refused clean must not print a plan: {:?}",
        clean.stdout
    );

    // `status` is a health snapshot, not a catalog gate: a broken overlay
    // makes the orphan row unavailable, but the other rows still print and the
    // command still succeeds.
    std::fs::create_dir_all(home.path().join(".cache")).expect("mkdir");
    let status = run_in(home.path(), &["status", "--json"]);
    assert_eq!(status.code, Some(0), "stderr: {}", status.stderr);
    let report: serde_json::Value = serde_json::from_str(&status.stdout).expect("one document");
    let row = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["id"] == "orphan.cache")
        .expect("the row is always present");
    assert!(
        row["unavailable"]
            .as_str()
            .unwrap_or_default()
            .contains("did not compile"),
        "the row says why it cannot decide: {row}"
    );
}

#[test]
fn the_blanket_sweep_does_not_take_a_glob_root_from_another_section() {
    // A glob root claims every directory it currently matches, not just the
    // literal text before the wildcard. Without that, `--only user-essentials`
    // would hand `~/.cache/Google/AndroidStudio<version>` to the residual sweep.
    let home = home();
    for relative in [
        ".cache/Google/AndroidStudio2024.2/blob",
        ".cache/unknown-app/blob",
    ] {
        write(home.path(), relative, "cache");
        age(&home.path().join(relative), 30);
    }
    for directory in [
        ".cache",
        ".cache/Google",
        ".cache/Google/AndroidStudio2024.2",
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

    assert_eq!(residual["items"], 2, "{residual}");
    assert!(home
        .path()
        .join(".cache/Google/AndroidStudio2024.2")
        .exists());
}

#[test]
fn clean_dry_run_and_apply_describe_the_same_plan() {
    let home = home();
    write(
        home.path(),
        ".cache/mozilla/firefox/profile/cache2/entries/blob",
        "cache body",
    );

    let preview = run_in(
        home.path(),
        &["clean", "--dry-run", "--json", "--only", "browsers"],
    );
    assert_eq!(preview.code, Some(0), "stderr: {}", preview.stderr);
    let preview: serde_json::Value = serde_json::from_str(&preview.stdout).expect("one document");
    assert_eq!(preview["mode"], "dry-run");
    assert_eq!(preview["log"], serde_json::Value::Null);
    assert_eq!(
        preview["funnel"]["removed"], 0,
        "a dry run removes nothing: {preview}"
    );
    let would = preview["funnel"]["would_remove"].as_u64().unwrap_or(0);
    assert!(would > 0, "the fixture must plan something: {preview}");

    let applied = run_in(
        home.path(),
        &["clean", "--yes", "--json", "--only", "browsers"],
    );
    assert_eq!(applied.code, Some(0), "stderr: {}", applied.stderr);
    let applied: serde_json::Value = serde_json::from_str(&applied.stdout).expect("one document");
    assert_eq!(applied["mode"], "apply");
    assert_eq!(
        applied["plan_hash"], preview["plan_hash"],
        "the prompt must describe exactly the plan that gets applied"
    );
    assert_eq!(
        applied["funnel"]["would_remove"], 0,
        "an applied run reports removals, not intentions: {applied}"
    );
    assert_eq!(
        applied["funnel"]["removed"].as_u64(),
        Some(would),
        "every previewed item must be removed or accounted for"
    );
    assert_eq!(
        applied["log"]["session"]
            .as_str()
            .map(|session| session.starts_with("clean-")),
        Some(true),
        "the applied run names its session: {applied}"
    );
    assert!(
        applied["log"]["path"]
            .as_str()
            .unwrap_or_default()
            .ends_with("operations.jsonl"),
        "the report names the log file: {applied}"
    );
}

const TOOL_CACHE_OVERLAY: &str = r#"
[[rule]]
id = "test.tool-cache"
section = "dev-tools"
kind = "tool-cache"
root = "{home}/.cache/sweep-tool-test"
evidence = "a fixture directory that exists only in this test"
recoverable = true
keep_days = 0
privilege = "user"
"#;

#[test]
fn a_tool_cache_rule_removes_its_root_and_nothing_beside_it() {
    let home = home();
    write(
        home.path(),
        ".config/sweep/rules.d/50-tool-cache.toml",
        TOOL_CACHE_OVERLAY,
    );
    write(
        home.path(),
        ".cache/sweep-tool-test/v1/objects/blob",
        "built artifact",
    );
    write(home.path(), ".cache/keep-me.txt", "someone else's file");

    let root = home.path().join(".cache/sweep-tool-test");
    let output = run_in(home.path(), &["clean", "--yes", "--only", "dev-tools"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    assert!(
        !root.exists(),
        "a tool cache owns its directory and removes it: {}",
        output.stdout
    );
    assert!(
        home.path().join(".cache/keep-me.txt").exists(),
        "a tool-cache rule must not widen to its parent"
    );
}

#[test]
fn the_clone_report_names_the_helper_command_that_can_clean_it() {
    // A report-only row that ends at "never deleted" is a dead end: the helper
    // that wrote the cache has a command for the rest of it, and only the helper
    // knows which files are safe to drop. The name comes from the installed man
    // page, so a helper whose flag was not verified stays unnamed.
    let home = home();
    write(
        home.path(),
        ".cache/paru/clone/tool/PKGBUILD",
        "pkgname=tool",
    );
    write(
        home.path(),
        ".cache/paru/clone/tool/tool-1.0.tar.gz",
        "source",
    );

    let output = run_in(home.path(), &["aur", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let notes: Vec<&str> = report["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .filter_map(|note| note.as_str())
        .collect();
    let hint = notes
        .iter()
        .find(|note| note.contains("-Sc"))
        .unwrap_or_else(|| panic!("the clone row needs a next action: {notes:?}"));
    assert!(
        hint.contains("paru -Sc") && hint.contains("cleans"),
        "one helper takes the singular form: {hint}"
    );
    assert!(
        !hint.contains("yay"),
        "a helper with no cache on this machine is not named: {hint}"
    );
    assert!(
        hint.contains("keeps VCS sources"),
        "the sentence has to say what the helper preserves: {hint}"
    );
}

#[test]
fn a_helper_whose_clean_flag_was_not_verified_gets_no_command_hint() {
    // `trizen` is in the catalog and its cache is walked, but its clean flag was
    // never read out of a man page here. Naming a flag sweep has not checked
    // would be a guess dressed as advice, so the row stays a report.
    let home = home();
    write(home.path(), ".cache/trizen/tool/PKGBUILD", "pkgname=tool");
    write(home.path(), ".cache/trizen/tool/tool-1.0.tar.gz", "source");

    let output = run_in(home.path(), &["aur", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let row = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|row| row["id"] == "aur.trizen.clones")
        .expect("the clone rule ran");
    assert_eq!(row["status"], "report_only", "{row}");
    let notes: Vec<&str> = report["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .filter_map(|note| note.as_str())
        .collect();
    assert!(
        !notes.iter().any(|note| note.contains("-Sc")),
        "no unverified command may be named: {notes:?}"
    );
}

#[test]
fn a_bare_clean_names_aur_instead_of_sweeping_helper_caches() {
    let home = home();
    write(
        home.path(),
        ".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst",
        "archive",
    );

    let output = run_in(home.path(), &["clean", "--dry-run", "--json"]);
    assert_eq!(output.code, Some(0), "stderr: {}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).expect("one document");
    let rule = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|run| run["id"] == "aur.paru.archives")
        .expect("the rule is listed even when another command owns it");
    assert_eq!(rule["status"], "command_scoped", "{rule}");
    assert!(
        rule["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("sweep aur"),
        "the skip must name the command to run: {rule}"
    );
    assert!(
        home.path()
            .join(".cache/paru/clone/tool/tool-1.0-1-x86_64.pkg.tar.zst")
            .exists(),
        "a bare clean must not touch AUR helper caches"
    );
}

#[test]
fn analyze_reports_a_missing_root_instead_of_an_empty_one() {
    let home = home();
    let missing = home.path().join("not-there");
    let output = run_in(
        home.path(),
        &["analyze", &missing.display().to_string(), "--largest"],
    );
    assert_eq!(output.code, Some(78), "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("cannot read"),
        "a missing root must not read as a tiny tree: {:?}",
        output.stderr
    );
}
