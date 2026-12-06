use super::*;
use std::path::Path;

fn xdg() -> Xdg {
    Xdg::resolve(|key| match key {
        "HOME" => Some("/home/u".into()),
        _ => None,
    })
    .expect("home")
}

#[test]
fn every_section_round_trips_through_its_name() {
    assert_eq!(Section::ALL.len(), 16);
    for section in Section::ALL {
        assert_eq!(Section::parse(section.as_str()), Some(section));
        assert_eq!(
            section.as_str().parse::<Section>().ok(),
            Some(section),
            "{section}"
        );
    }
}

#[test]
fn an_unknown_section_lists_the_valid_ones() {
    let error = "cleanup".parse::<Section>().unwrap_err();
    assert!(error.contains("user-essentials"), "{error}");
}

#[test]
fn section_names_are_unique() {
    let mut names: Vec<&str> = Section::ALL.iter().map(|s| s.as_str()).collect();
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(names.len(), before);
}

#[test]
fn every_kind_round_trips_through_its_name() {
    for kind in Kind::ALL {
        assert_eq!(Kind::parse(kind.as_str()), Ok(kind));
    }
}

#[test]
fn if_missing_owner_names_the_alternative() {
    let error = Kind::parse("if-missing-owner").unwrap_err();
    let note = error.expect("note");
    assert!(note.contains("not supported"), "{note}");
    assert!(note.contains("report-only"), "{note}");
    assert!(Kind::parse("dir_sweep").unwrap_err().is_none());
}

#[test]
fn requirements_parse_by_prefix() {
    assert_eq!(
        Requirement::parse("bin:cargo").unwrap(),
        Requirement::Bin("cargo".into())
    );
    assert!(matches!(
        Requirement::parse("dir:{home}/.cargo").unwrap(),
        Requirement::Dir(_)
    ));
    assert!(Requirement::parse("cargo").is_err());
    assert!(Requirement::parse("bin:/usr/bin/cargo").is_err());
    let error = Requirement::parse("pkg:pacman").unwrap_err();
    assert!(error.contains("not supported"), "{error}");
    assert!(error.contains("bin: or dir:"), "{error}");
}

#[test]
fn a_bin_requirement_checks_the_executable_bit() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("tool");
    std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let requirement = Requirement::Bin("tool".into());
    assert!(requirement.satisfied_with(&xdg(), Some(temp.path().as_os_str())));

    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!requirement.satisfied_with(&xdg(), Some(temp.path().as_os_str())));
    assert!(!requirement.satisfied_with(&xdg(), None));
}

#[test]
fn a_dir_requirement_expands_the_template() {
    let temp = tempfile::tempdir().unwrap();
    let xdg = Xdg::resolve(|key| match key {
        "HOME" => Some(temp.path().as_os_str().to_os_string()),
        _ => None,
    })
    .unwrap();
    std::fs::create_dir_all(temp.path().join(".cargo")).unwrap();
    let requirement = Requirement::parse("dir:{home}/.cargo").unwrap();
    assert!(requirement.satisfied(&xdg));
    let missing = Requirement::parse("dir:{home}/.rustup").unwrap();
    assert!(!missing.satisfied(&xdg));
}

#[test]
fn select_puts_the_deeper_root_first() {
    let xdg = xdg();
    let sources = vec![Source::new(
        "test.toml",
        r#"
[[rule]]
id = "broad"
section = "user-essentials"
kind = "dir-age"
root = "{cache}"
evidence = "cache"
recoverable = true
keep_days = 7
privilege = "user"

[[rule]]
id = "narrow"
section = "user-essentials"
kind = "dir-age"
root = "{cache}/thumbnails"
evidence = "thumbnails"
recoverable = true
keep_days = 30
privilege = "user"
"#,
    )];
    let set = RuleSet::from_sources(&sources, &xdg).expect("loads");
    let selected = set.select(&[], &xdg);
    assert_eq!(selected[0].id.as_str(), "narrow");
    assert_eq!(selected[1].id.as_str(), "broad");
}

#[test]
fn select_filters_by_section() {
    let xdg = xdg();
    let sources = builtin::sources();
    let set = RuleSet::from_sources(&sources, &xdg).expect("builtins load");
    let selected = set.select(&[Section::DevTools], &xdg);
    assert!(!selected.is_empty());
    assert!(selected
        .iter()
        .all(|rule| rule.section == Section::DevTools));
}

#[test]
fn section_totals_count_disabled_rules() {
    // The section header says "N rules, M enabled": a rule that is switched
    // off is still part of the catalog and must not disappear from the
    // total, or a reviewer cannot see what exists.
    let xdg = xdg();
    let body = r#"
[[rule]]
id = "test.on"
section = "user-essentials"
kind = "dir-sweep"
root = "{cache}/on"
evidence = "a fixture that exists only in this test"
recoverable = true
privilege = "user"

[[rule]]
id = "test.off"
section = "user-essentials"
kind = "dir-sweep"
root = "{cache}/off"
evidence = "a fixture that exists only in this test"
recoverable = true
privilege = "user"
enabled = false
"#;
    let set =
        RuleSet::from_sources(&[Source::new("test.toml", body)], &xdg).expect("fixture loads");
    let summary = set
        .sections()
        .into_iter()
        .find(|summary| summary.section == Section::UserEssentials)
        .expect("the fixture section");
    assert_eq!(summary.rules, 2, "the total includes what is switched off");
    assert_eq!(summary.enabled, 1);
}

#[test]
fn expanded_roots_are_absolute() {
    let xdg = xdg();
    let set = RuleSet::from_sources(&builtin::sources(), &xdg).expect("builtins load");
    for rule in set.rules() {
        let root = rule.root.literal_prefix(&xdg);
        assert!(root.is_absolute(), "{} -> {}", rule.id, root.display());
        assert!(
            !root
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
            "{} -> {}",
            rule.id,
            root.display()
        );
    }
}

/// `expanded_root` is a public accessor with no precondition, so a glob root
/// must answer rather than panic.
///
/// It used to call `Template::expand`, whose `debug_assert` fires on a
/// pattern. A fuzz target walks every rule the compiler accepts, reached
/// that assert and reported a panic on a rule the compiler was right to
/// accept; the same call from a debug build of the CLI would have aborted.
#[test]
fn a_glob_root_expands_to_its_literal_prefix_instead_of_panicking() {
    let xdg = xdg();
    let body = r#"
[[rule]]
id = "dev.example.versioned"
section = "dev-tools"
kind = "dir-age"
root = "{cache}/Google/AndroidStudio*"
evidence = "regenerated by the tool"
recoverable = true
keep_days = 30
privilege = "user"
"#;
    let set =
        RuleSet::from_sources(&[Source::new("test.toml", body)], &xdg).expect("fixture loads");
    let rule = &set.rules()[0];
    assert!(rule.root.has_glob());
    assert_eq!(
        rule.expanded_root(&xdg),
        rule.root.literal_prefix(&xdg),
        "a glob root has no single expansion"
    );
    assert_eq!(
        rule.expanded_root(&xdg),
        xdg.cache.join("Google"),
        "the literal prefix stops at the pattern"
    );
}

#[test]
fn builtin_ids_are_unique_and_sections_are_covered() {
    let xdg = xdg();
    let set = RuleSet::from_sources(&builtin::sources(), &xdg).expect("builtins load");
    let mut ids: Vec<String> = set.rules().iter().map(|r| r.id.to_string()).collect();
    ids.sort();
    let before = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), before, "duplicate built-in rule id");
    let covered: BTreeSet<Section> = set.rules().iter().map(|r| r.section).collect();
    assert_eq!(covered.len(), 16, "every section needs at least one rule");
}

#[test]
fn rule_cutoffs_are_in_the_past() {
    let xdg = xdg();
    let set = RuleSet::from_sources(&builtin::sources(), &xdg).expect("builtins load");
    let now = 1_700_000_000;
    for rule in set.rules() {
        assert!(rule.cutoff(now) <= now, "{}", rule.id);
    }
}

#[test]
fn pattern_and_exclude_lookup_work_through_the_rule() {
    let xdg = xdg();
    let sources = vec![Source::new(
        "test.toml",
        r#"
[[rule]]
id = "a.b"
section = "dev-tools"
kind = "file-pattern"
root = "{cache}/x"
evidence = "crates"
recoverable = true
keep_days = 30
privilege = "user"
pattern = ["*.crate", "*.tmp"]
exclude = ["keep/**"]
"#,
    )];
    let set = RuleSet::from_sources(&sources, &xdg).expect("loads");
    let rule = &set.rules()[0];
    assert!(rule.matches_pattern(Path::new("a/x.crate")));
    assert!(rule.matches_pattern(Path::new("b/y.tmp")));
    assert!(!rule.matches_pattern(Path::new("b/y.zip")));
    assert!(rule.excludes(Path::new("keep")));
    assert!(rule.excludes(Path::new("keep/deep/file")));
    assert!(!rule.excludes(Path::new("other")));
}
