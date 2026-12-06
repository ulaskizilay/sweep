use super::*;
use crate::probe::RealProbe;
use std::fs::{File, FileTimes};
use std::time::{Duration, SystemTime};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

fn age(path: &Path, days: i64) {
    let when = SystemTime::now() - Duration::from_secs((days.max(0) as u64) * 86_400);
    File::open(path)
        .expect("open")
        .set_times(FileTimes::new().set_modified(when))
        .expect("set mtime");
}

fn tree(files: &[&str]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("tempdir");
    for relative in files {
        let path = temp.path().join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, "body").expect("write");
    }
    temp
}

fn run(root: &Path, depth: usize, keep_days: u32) -> Discovery {
    let probe = RealProbe::new().expect("probe").with_open_scan();
    discover(root, depth, keep_days, now(), &Limits::default(), &probe)
}

fn names(discovery: &Discovery, root: &Path) -> Vec<String> {
    discovery
        .artifacts
        .iter()
        .map(|artifact| {
            artifact
                .path
                .strip_prefix(root)
                .expect("below root")
                .display()
                .to_string()
        })
        .collect()
}

#[test]
fn a_node_modules_beside_a_package_json_is_selected() {
    let temp = tree(&[
        "web/package.json",
        "web/node_modules/left-pad/index.js",
        "web/src/app.js",
    ]);
    age(&temp.path().join("web/node_modules"), 60);

    let found = run(temp.path(), 6, 30);
    assert_eq!(names(&found, temp.path()), ["web/node_modules"]);
    assert_eq!(found.projects.len(), 1);
    assert_eq!(found.projects[0].manifest, "package.json");
}

#[test]
fn a_node_modules_without_its_manifest_is_skipped_with_a_reason() {
    let temp = tree(&["web/node_modules/left-pad/index.js", "web/README.md"]);
    age(&temp.path().join("web/node_modules"), 60);

    let found = run(temp.path(), 6, 30);
    assert!(
        found.artifacts.is_empty(),
        "{:?}",
        names(&found, temp.path())
    );
    assert!(
        found
            .skipped
            .iter()
            .any(|skipped| skipped.path.ends_with("web/node_modules")
                && skipped.reason.contains("no manifest")),
        "{:?}",
        found.skipped
    );
}

#[test]
fn a_manifest_beside_the_wrong_artifact_selects_nothing() {
    // `target` is Cargo's output. A `package.json` project that happens to
    // have a `target` directory is not a Cargo build, and deleting it would
    // be deleting a directory this table did not understand.
    let temp = tree(&["web/package.json", "web/target/something"]);
    age(&temp.path().join("web/target"), 60);

    let found = run(temp.path(), 6, 30);
    assert!(
        found.artifacts.is_empty(),
        "{:?}",
        names(&found, temp.path())
    );
    assert!(found
        .skipped
        .iter()
        .any(|skipped| skipped.path.ends_with("web/target")));
}

#[test]
fn terraform_providers_need_a_terraform_file_beside_them() {
    let temp = tree(&[
        "infra/main.tf",
        "infra/.terraform/providers/registry.terraform.io/hashicorp/aws",
        "web/package.json",
        "web/.terraform/providers/x",
    ]);
    age(&temp.path().join("infra/.terraform"), 60);
    age(&temp.path().join("web/.terraform"), 60);

    let found = run(temp.path(), 6, 30);
    assert_eq!(names(&found, temp.path()), ["infra/.terraform"]);
    assert!(
        found
            .skipped
            .iter()
            .any(|skipped| skipped.path.ends_with("web/.terraform")),
        "a .terraform in a project with no .tf file is not a target"
    );
}

#[test]
fn a_python_output_directory_needs_a_python_manifest() {
    let temp = tree(&[
        "py/pyproject.toml",
        "py/htmlcov/index.html",
        "js/package.json",
        "js/htmlcov/index.html",
    ]);
    age(&temp.path().join("py/htmlcov"), 60);
    age(&temp.path().join("js/htmlcov"), 60);

    let found = run(temp.path(), 6, 30);
    assert_eq!(names(&found, temp.path()), ["py/htmlcov"]);
}

#[test]
fn a_recent_artifact_is_kept() {
    let temp = tree(&["web/package.json", "web/node_modules/left-pad/index.js"]);
    let found = run(temp.path(), 6, 30);
    assert!(found.artifacts.is_empty());
    assert!(found
        .skipped
        .iter()
        .any(|skipped| skipped.reason.contains("retention")));
}

#[test]
fn a_project_inside_an_artifact_is_not_a_project() {
    // Published packages ship a `package.json`. Descending into
    // `node_modules` would turn every dependency into a project and its
    // nested `node_modules` into a target.
    let temp = tree(&[
        "web/package.json",
        "web/node_modules/dep/package.json",
        "web/node_modules/dep/node_modules/inner/index.js",
    ]);
    age(&temp.path().join("web/node_modules"), 60);
    age(&temp.path().join("web/node_modules/dep/node_modules"), 60);

    let found = run(temp.path(), 6, 30);
    assert_eq!(names(&found, temp.path()), ["web/node_modules"]);
    assert_eq!(found.projects.len(), 1, "only the project the user opened");
}

#[test]
fn a_toolchain_cache_is_never_a_project() {
    let temp = tree(&[
        ".cargo/registry/src/crate/Cargo.toml",
        ".cargo/registry/src/crate/target/debug/x",
        ".rustup/toolchains/stable/Cargo.toml",
    ]);
    age(&temp.path().join(".cargo/registry/src/crate/target"), 60);
    age(&temp.path().join(".rustup"), 60);

    let found = run(temp.path(), 6, 30);
    assert!(
        found.artifacts.is_empty(),
        "{:?}",
        names(&found, temp.path())
    );
    assert!(found.projects.is_empty(), "{:?}", found.projects);
}

#[test]
fn a_symlinked_artifact_is_not_followed() {
    let temp = tree(&["web/package.json"]);
    std::os::unix::fs::symlink("/usr", temp.path().join("web/node_modules")).expect("symlink");

    let found = run(temp.path(), 6, 30);
    assert!(found.artifacts.is_empty());
    assert!(found
        .skipped
        .iter()
        .any(|skipped| skipped.reason.contains("symbolic link")));
}

#[test]
fn nested_projects_are_both_found() {
    let temp = tree(&[
        "repos/web/package.json",
        "repos/web/node_modules/x/index.js",
        "repos/web/packages/ui/package.json",
        "repos/web/packages/ui/node_modules/y/index.js",
    ]);
    age(&temp.path().join("repos/web/node_modules"), 60);
    age(&temp.path().join("repos/web/packages/ui/node_modules"), 60);

    let found = run(temp.path(), 6, 30);
    assert_eq!(
        names(&found, temp.path()),
        [
            "repos/web/node_modules",
            "repos/web/packages/ui/node_modules"
        ]
    );
    assert_eq!(found.projects.len(), 2);
}

#[test]
fn a_python_virtualenv_needs_a_python_manifest() {
    let temp = tree(&[
        "app/pyproject.toml",
        "app/.venv/lib/python3/site-packages/x.py",
        "app/notes/.venv/lib/python3/site-packages/x.py",
    ]);
    age(&temp.path().join("app/.venv"), 60);
    age(&temp.path().join("app/notes/.venv"), 60);

    let found = run(temp.path(), 6, 30);
    assert_eq!(names(&found, temp.path()), ["app/.venv"]);
}

#[test]
fn a_csharp_project_file_is_matched_by_suffix() {
    let temp = tree(&["dotnet/App.csproj", "dotnet/obj/project.assets.json"]);
    age(&temp.path().join("dotnet/obj"), 60);

    let found = run(temp.path(), 6, 30);
    assert_eq!(names(&found, temp.path()), ["dotnet/obj"]);
}

#[test]
fn the_depth_limit_is_counted_from_the_root() {
    let temp = tree(&[
        "a/b/c/d/web/package.json",
        "a/b/c/d/web/node_modules/x/index.js",
    ]);
    age(&temp.path().join("a/b/c/d/web/node_modules"), 60);

    // Depth 4 reaches `a/b/c/d` but not the project one level below it.
    assert!(run(temp.path(), 4, 30).artifacts.is_empty());
    assert_eq!(
        names(&run(temp.path(), 5, 30), temp.path()),
        ["a/b/c/d/web/node_modules"]
    );
}

#[test]
fn a_missing_root_is_reported_rather_than_treated_as_empty() {
    let temp = tempfile::tempdir().expect("tempdir");
    let found = run(&temp.path().join("nope"), 6, 30);
    assert!(found.missing_root);
    assert!(!found.complete());
    assert!(found.artifacts.is_empty());
}

#[test]
fn two_runs_find_the_same_artifacts() {
    let temp = tree(&[
        "a/package.json",
        "a/node_modules/x/index.js",
        "b/Cargo.toml",
        "b/target/debug/y",
    ]);
    age(&temp.path().join("a/node_modules"), 60);
    age(&temp.path().join("b/target"), 60);

    let first = run(temp.path(), 6, 30);
    let second = run(temp.path(), 6, 30);
    assert_eq!(names(&first, temp.path()), names(&second, temp.path()));
    assert_eq!(names(&first, temp.path()), ["a/node_modules", "b/target"]);
}
