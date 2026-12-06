use super::*;

fn xdg_at(home: &Path) -> Xdg {
    Xdg::resolve(|key| match key {
        "HOME" => Some(home.as_os_str().to_os_string()),
        _ => None,
    })
    .expect("home")
}

#[test]
fn every_task_in_the_table_is_unique_and_names_a_target() {
    let mut ids: Vec<&str> = TASKS.iter().map(|task| task.id).collect();
    ids.sort_unstable();
    let count = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), count, "two tasks share an id");
    for task in TASKS {
        assert!(!task.target.is_empty(), "{} has no target", task.id);
        assert!(!task.program.is_empty(), "{} has no program", task.id);
    }
}

#[test]
fn every_task_targets_something_inside_home() {
    // The user-side half runs as the user. A target outside `$HOME` is
    // root-owned on a normal Arch install, so the tool could not write it
    // and the task would report success while changing nothing - which is
    // exactly what a user-journal vacuum did before it was removed.
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    for task in TASKS {
        let target = resolve(task.target, &xdg);
        assert!(
            target.starts_with(&xdg.home),
            "{} targets {}, which is outside the home directory",
            task.id,
            target.display()
        );
    }
}

#[test]
fn a_task_whose_directory_is_missing_is_skipped_with_a_reason() {
    // A pure check, not `plan()`: the readiness answer used to depend on
    // whether the host had `fc-cache`, so the same test asserted "does not
    // exist" on an Arch container with fontconfig and "is not installed" on
    // one without it.
    let temp = tempfile::tempdir().expect("tempdir");
    let missing = temp.path().join(".cache/fontconfig");
    let reason =
        readiness("fc-cache", true, &missing).expect_err("the fixture directory is absent");
    assert!(reason.contains("does not exist"), "{reason}");
    assert!(
        reason.contains(&missing.display().to_string()),
        "the reason names the path it looked at: {reason}"
    );
}

#[test]
fn a_missing_program_is_named_before_a_missing_directory() {
    // Both are wrong in a fresh home without fontconfig, and the tool is the
    // fix that has to come first: the directory is created by using it.
    let temp = tempfile::tempdir().expect("tempdir");
    let reason = readiness("fc-cache", false, &temp.path().join(".cache/fontconfig"))
        .expect_err("the program is absent");
    assert_eq!(reason, "fc-cache is not installed");
}

#[test]
fn a_present_directory_and_program_makes_a_task_runnable() {
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    std::fs::create_dir_all(xdg.home.join(".cache/fontconfig")).expect("mkdir");
    let planned = plan(&xdg);
    let font = planned
        .iter()
        .find(|task| task.task.id == "font-cache")
        .expect("font-cache");
    assert_eq!(font.target, xdg.home.join(".cache/fontconfig"));
    assert_eq!(font.command_line(), "fc-cache -f");
    if program_exists("fc-cache") {
        assert!(font.ready.is_ok(), "{:?}", font.ready);
    }
}

#[test]
fn an_argument_template_resolves_to_the_home_it_was_planned_for() {
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    std::fs::create_dir_all(xdg.home.join(".local/share/applications")).expect("mkdir");
    let planned = plan(&xdg);
    let desktop = planned
        .iter()
        .find(|task| task.task.id == "desktop-database")
        .expect("desktop-database");
    let expected = format!("{}/.local/share/applications", xdg.home.display());
    assert_eq!(
        desktop
            .argv
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
        [expected]
    );
}

#[test]
fn the_plan_says_what_needs_root_instead_of_running_it() {
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    let text = plan_text(&plan(&xdg), &xdg);
    assert!(text.contains("sudo fstrim --all"), "{text}");
    assert!(text.contains("sudo mandb"), "{text}");
    assert!(text.contains("sweep optimize"), "{text}");
    for task in TASKS {
        assert!(text.contains(task.id), "{} missing from the plan", task.id);
    }
}

#[test]
fn a_result_line_says_ok_failed_or_skipped_and_why() {
    let ok = Outcome {
        id: "font-cache",
        title: "rebuild the fontconfig index",
        state: State::Ok,
        message: None,
        seconds: 1.25,
        reclaimed: Some(1024 * 1024),
        command: Some("fc-cache -f".to_string()),
    };
    let text = result_line(14, &ok, 1);
    assert!(text.contains("ok"), "{text}");
    assert!(text.contains("1.0 MiB reclaimed"), "{text}");
    assert!(text.contains("1.2s") || text.contains("1.3s"), "{text}");
    assert!(text.contains("ran: fc-cache -f"), "{text}");

    let failed = Outcome {
        id: "mime-database",
        title: "rebuild the MIME index",
        state: State::Failed,
        message: Some("exit status 1: bad magic".to_string()),
        seconds: 0.1,
        reclaimed: None,
        command: Some("update-mime-database /home/u/.local/share/mime".to_string()),
    };
    let text = result_line(14, &failed, 0);
    assert!(text.contains("failed"), "{text}");
    assert!(text.contains("exit status 1: bad magic"), "{text}");
    assert!(!text.contains("ran:"), "a quiet line names no command");

    let skipped = Outcome {
        id: "desktop-database",
        title: "rebuild the application index",
        state: State::Skipped,
        message: Some("update-desktop-database is not installed".to_string()),
        seconds: 0.0,
        reclaimed: None,
        command: None,
    };
    let text = result_line(14, &skipped, 0);
    assert!(text.contains("skipped"), "{text}");
    assert!(
        text.contains("update-desktop-database is not installed"),
        "{text}"
    );
}

#[test]
fn a_path_under_home_is_displayed_with_a_tilde() {
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    assert_eq!(
        display_path(&xdg.home.join(".cache/fontconfig"), &xdg),
        "~/.cache/fontconfig"
    );
    assert_eq!(
        display_path(Path::new("/usr/share/man"), &xdg),
        "/usr/share/man"
    );
}

#[test]
fn a_missing_program_is_a_skip_not_a_failure() {
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    std::fs::create_dir_all(xdg.home.join(".cache/fontconfig")).expect("mkdir");
    static TASK: Task = Task {
        id: "not-a-program",
        title: "nothing",
        program: "sweep-no-such-program-anywhere",
        args: &[],
        target: "{home}/.cache/fontconfig",
        measure: false,
    };
    let scheduled = Scheduled {
        task: &TASK,
        program: TASK.program,
        argv: Vec::new(),
        target: xdg.home.join(".cache/fontconfig"),
        ready: Err(format!("{} is not installed", TASK.program)),
    };
    let outcome = skipped(&scheduled);
    assert_eq!(outcome.state, State::Skipped);
    assert!(outcome
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("is not installed"));
    assert!(
        outcome.command.is_none(),
        "nothing ran, so nothing is named"
    );
}

#[test]
fn a_dry_run_plan_never_claims_a_task_ran() {
    let temp = tempfile::tempdir().expect("tempdir");
    let xdg = xdg_at(temp.path());
    let scheduled = plan(&xdg);
    let outcome = planned(&scheduled[0]);
    assert!(
        matches!(outcome.state, State::Planned | State::Skipped),
        "{outcome:?}"
    );
}
