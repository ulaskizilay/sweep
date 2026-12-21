use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn sweep() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sweep"))
}

/// A binary invocation with every XDG variable pointed at a temporary home.
///
/// `clean` and `rules` resolve their roots from the environment, so a test that
/// inherited the developer's real `$HOME` would scan it: slow, machine-dependent
/// and, for the write-nothing assertion, meaningless.
pub fn sweep_in(home: &Path) -> Command {
    let mut command = sweep();
    command.env("HOME", home);
    for key in [
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        command.env_remove(key);
    }
    command
}

pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

pub fn run(args: &[&str]) -> Output {
    collect(sweep().args(args).output().expect("spawn sweep"))
}

pub fn run_in(home: &Path, args: &[&str]) -> Output {
    collect(sweep_in(home).args(args).output().expect("spawn sweep"))
}

pub fn collect(output: std::process::Output) -> Output {
    Output {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).expect("utf-8 stdout"),
        stderr: String::from_utf8(output.stderr).expect("utf-8 stderr"),
    }
}

/// Hex, the way the child expects a path: bytes, not a lossy string.
pub fn hex_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// ----------------------------------------------------------------- rules ---

pub fn home() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

pub fn write(root: &Path, relative: &str, body: &str) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&path, body).expect("write");
}

/// A file whose `st_blocks` stays above the size floor on a filesystem with
/// transparent compression: a zero-filled file can shrink to nothing.
pub fn write_blob(path: &Path) {
    let mut blob = vec![0u8; 2 * 1024 * 1024];
    let mut state = 0x9e37_79b9u32;
    for byte in &mut blob {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = state as u8;
    }
    std::fs::write(path, blob).expect("write");
}

/// Every path below `root`, sorted.
///
/// Used as a before/after fingerprint: a dry run may not create, remove or
/// rewrite anything, and a set comparison catches all three without needing to
/// know which file the implementation might have touched.
pub fn snapshot(root: &Path) -> BTreeSet<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in read.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path.clone());
            }
            seen.insert(path);
        }
    }
    seen
}

pub const BROKEN_OVERLAY: &str = r#"
[[rule]]
id = "user.bad"
section = "user-essentials"
kind = "dir-sweep"
root = "/usr/share"
evidence = "a rule cannot opt out of the compile-time protected list"
recoverable = true
keep_days = 0
privilege = "user"
"#;

// ----------------------------------------------------------------- clean ---

/// One row per line from the operation log, parsed.
pub fn log_rows(home: &Path) -> Vec<serde_json::Value> {
    let path = home.join(".local/state/sweep/operations.jsonl");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    raw.lines()
        .map(|line| serde_json::from_str(line).expect("one JSON record per line"))
        .collect()
}

pub fn firefox_cache(home: &Path) -> PathBuf {
    home.join(".cache/mozilla/firefox/profile/cache2/entries/blob")
}

// -------------------------------------------------------------- versions ---

/// A tool that installs every release beside the last one, the way `claude`
/// does: one file per version below `versions/`, and a launcher that points at
/// the one in use.
///
/// Every entry is aged, because `keep_days = 0` is still a recency floor and a
/// file written this second would be kept by it.
pub fn versions_home(entries: &[&str]) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let home = home();
    let root = home.path().join(".local/share/claude/versions");
    std::fs::create_dir_all(&root).expect("mkdir");
    for name in entries {
        let path = root.join(name);
        write_blob(&path);
        age_file(&path, 90);
    }
    let launcher = home.path().join(".local/bin/claude");
    std::fs::create_dir_all(launcher.parent().expect("parent")).expect("mkdir");
    (home, root, launcher)
}

pub fn version_rule<'a>(report: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|rule| rule["id"] == id)
        .unwrap_or_else(|| panic!("{id} must be in the report"))
}

/// `st_blocks * 512`, the number the plan reports and `du` prints.
pub fn accounted(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).expect("metadata").blocks() * 512
}

// ------------------------------------------------------------ model caches ---

/// A hub repository laid out the way `huggingface_hub` writes one, every file
/// old enough to be a candidate: one blob a snapshot links to, one orphan and
/// one abandoned download.
///
/// Returns `(root, used, orphan, incomplete)`.
pub fn hub_cache(home: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let root = home.join(".cache/huggingface/hub/models--org--name");
    write(
        home,
        ".cache/huggingface/hub/models--org--name/blobs/used",
        "used weights",
    );
    write(
        home,
        ".cache/huggingface/hub/models--org--name/blobs/orphan",
        "orphan weights",
    );
    write(
        home,
        ".cache/huggingface/hub/models--org--name/blobs/abc.incomplete",
        "half a download",
    );
    write(
        home,
        ".cache/huggingface/hub/models--org--name/refs/main",
        "deadbee",
    );
    std::fs::create_dir_all(root.join("snapshots/deadbee")).expect("mkdir");
    std::os::unix::fs::symlink(
        "../../blobs/used",
        root.join("snapshots/deadbee/config.json"),
    )
    .expect("symlink");

    for relative in [
        "blobs/used",
        "blobs/orphan",
        "blobs/abc.incomplete",
        "snapshots/deadbee/config.json",
        "snapshots/deadbee",
        "snapshots",
    ] {
        age(&root.join(relative), 200);
    }

    (
        root.clone(),
        root.join("blobs/used"),
        root.join("blobs/orphan"),
        root.join("blobs/abc.incomplete"),
    )
}

/// Backdates a path's mtime. `touch -d` is not portable enough for a test that
/// must also stamp symlinks and directories, so this uses the same syscall.
pub fn age(path: &Path, days: u64) {
    let when = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
    let file = std::fs::File::open(path).expect("open for mtime");
    file.set_times(std::fs::FileTimes::new().set_modified(when))
        .expect("set mtime");
}

// ------------------------------------------------------------------ aur ---

pub fn age_file(path: &Path, days: u64) {
    let when = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
    std::fs::File::options()
        .read(true)
        .open(path)
        .expect("open")
        .set_times(std::fs::FileTimes::new().set_modified(when))
        .expect("set mtime");
}

// ---------------------------------------------------------------- purge ---

/// A home with three projects, one artifact-shaped directory with no manifest,
/// and a link inside an artifact.
pub fn project_home() -> tempfile::TempDir {
    let home = home();
    write(home.path(), "web/package.json", "{}");
    write(home.path(), "web/src/index.js", "console.log(1);");
    write(
        home.path(),
        "web/node_modules/left-pad/index.js",
        "module.exports = 1;",
    );
    write(
        home.path(),
        "rustproj/Cargo.toml",
        "[package]\nname = \"x\"\n",
    );
    write(home.path(), "rustproj/src/main.rs", "fn main() {}");
    write(home.path(), "rustproj/target/debug/app", "binary");
    write(home.path(), "pyproj/pyproject.toml", "[project]\n");
    write(home.path(), "pyproj/pkg/mod.py", "x = 1");
    write(home.path(), "pyproj/.venv/bin/activate", "# venv");
    // No manifest: artifact-shaped, but nothing says a build produced it.
    write(home.path(), "stray/node_modules/x/index.js", "x");
    write(home.path(), "notes/todo.md", "keep me");

    std::fs::create_dir_all(home.path().join("web/node_modules/.bin")).expect("mkdir");
    std::os::unix::fs::symlink(
        "../left-pad/index.js",
        home.path().join("web/node_modules/.bin/left-pad"),
    )
    .expect("link inside the artifact");
    write(home.path(), "tools/python3", "interpreter fixture");
    std::os::unix::fs::symlink(
        home.path().join("tools/python3"),
        home.path().join("pyproj/.venv/bin/python3"),
    )
    .expect("venv interpreter link");

    // A month of not building is the whole premise of `keep_days = 30`.
    for relative in [
        "web",
        "web/package.json",
        "web/src",
        "web/node_modules",
        "web/node_modules/left-pad",
        "rustproj",
        "rustproj/Cargo.toml",
        "rustproj/target",
        "pyproj",
        "pyproj/pyproject.toml",
        "pyproj/.venv",
        "stray",
        "stray/node_modules",
        "notes",
    ] {
        let path = home.path().join(relative);
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(60 * 86_400);
        // `-h` semantics: the link's own mtime, not its target's.
        let meta = std::fs::symlink_metadata(&path).expect("metadata");
        let _ = meta;
        std::fs::File::options()
            .read(true)
            .open(&path)
            .expect("open")
            .set_times(std::fs::FileTimes::new().set_modified(when))
            .expect("set mtime");
    }
    home
}

// ------------------------------------------------------------- analyze (M6b) ---

/// A home with three files of known size, one of them old.
pub fn analyzed_home() -> tempfile::TempDir {
    let home = home();
    write(home.path(), "media/big.iso", &"x".repeat(64 * 1024));
    write(home.path(), "notes.txt", &"y".repeat(1024));
    write(
        home.path(),
        "media/nested/medium.bin",
        &"z".repeat(8 * 1024),
    );
    age_file(&home.path().join("media/big.iso"), 40);
    home
}

// ------------------------------------------------------------ optimize (M7) ---

/// A home with the four directories `optimize` knows about, plus a `PATH` of
/// stub programs, so the test never rebuilds the developer's real indexes.
pub fn optimize_home() -> (tempfile::TempDir, PathBuf) {
    let home = home();
    for relative in [
        ".cache/fontconfig",
        ".local/share/applications",
        ".local/share/mime",
    ] {
        std::fs::create_dir_all(home.path().join(relative)).expect("mkdir");
    }
    let bin = home.path().join("stubbin");
    std::fs::create_dir_all(&bin).expect("mkdir");
    stub_timeout(&bin);
    (home, bin)
}

pub fn stub(bin: &Path, name: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = bin.join(name);
    std::fs::write(
        &path,
        format!("#!/bin/sh\necho \"{}\" >> \"$MARKER\"\nexit 0\n", name),
    )
    .expect("write stub");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// A `timeout` that drops its deadline and runs the command, so the plan's
/// real argv is exercised while `PATH` stays confined to the stub directory.
pub fn stub_timeout(bin: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let path = bin.join("timeout");
    std::fs::write(&path, "#!/bin/sh\nshift\nexec \"$@\"\n").expect("write stub");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

pub fn run_with_path(home: &Path, path: &Path, args: &[&str]) -> Output {
    let marker = home.join("marker");
    collect(
        sweep_in(home)
            .env("PATH", path)
            .env("MARKER", &marker)
            .args(args)
            .output()
            .expect("spawn sweep"),
    )
}

// ----------------------------------------------------------- uninstall (M7b) ---

/// A home with stub `pacman` and `run0` on `PATH`, plus a fixture directory the
/// stubs read.
///
/// Nothing here can reach the real package database or ask for a real password:
/// `PATH` holds only the stub directory, and the only privileged program the
/// command can find is the stub, which records its argv instead of running it.
pub struct Pacman {
    pub home: tempfile::TempDir,
    pub bin: PathBuf,
    pub fixture: PathBuf,
}

/// `cat` is not available: `PATH` holds only the stub directory, so the body
/// uses shell builtins only. That confinement is the point of the fixture.
const PACMAN_STUB: &str = r#"#!/bin/sh
dump() { while IFS= read -r line; do printf '%s\n' "$line"; done < "$1"; }
case "$1" in
  -Qe) [ -f "$FIXTURE/explicit" ] && dump "$FIXTURE/explicit"; exit 0 ;;
  -Qtd) [ -f "$FIXTURE/orphans" ] && dump "$FIXTURE/orphans"; exit 0 ;;
  -Qlq) [ -f "$FIXTURE/files/$2" ] && dump "$FIXTURE/files/$2"; exit 0 ;;
  -Rs) if [ -f "$FIXTURE/transaction" ]; then dump "$FIXTURE/transaction"; exit 0; fi
       printf 'error: target not found\n' >&2; exit 1 ;;
  *) printf 'stub pacman: unexpected %s\n' "$*" >&2; exit 9 ;;
esac
"#;

/// Records the argv it was handed, then exits 0 so a removal can be observed
/// without one happening.
const RUN0_STUB: &str = r#"#!/bin/sh
shift
printf '%s\n' "$@" >> "$MARKER"
printf 'removing packages\n'
exit 0
"#;

pub fn script(bin: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = bin.join(name);
    // Written beside the target and renamed: writing a script that is already
    // being exec'd is ETXTBSY on a re-run.
    let temporary = bin.join(format!(".{name}.tmp"));
    std::fs::write(&temporary, body).expect("write stub");
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::rename(&temporary, &path).expect("rename stub");
}

impl Pacman {
    /// Two explicit packages, one of them protected, and one orphan.
    pub fn new() -> Self {
        let home = home();
        let bin = home.path().join("stubbin");
        let fixture = home.path().join("fixture");
        std::fs::create_dir_all(&bin).expect("mkdir bin");
        std::fs::create_dir_all(fixture.join("files")).expect("mkdir fixture");
        script(&bin, "pacman", PACMAN_STUB);
        script(&bin, "run0", RUN0_STUB);

        std::fs::write(
            fixture.join("explicit"),
            "firefox 159.0-1\nark 26.08.2-1\nbase 3-3\n",
        )
        .expect("explicit");
        std::fs::write(fixture.join("orphans"), "geckodriver 0.36.0-1\n").expect("orphans");

        // The transaction: the named package plus one dependency, with real
        // files behind them so the size and the count are not invented.
        std::fs::write(
            fixture.join("transaction"),
            "firefox 159.0-1\ngeckodriver 0.36.0-1\n",
        )
        .expect("transaction");
        let mut files = String::new();
        for (name, bytes) in [("firefox", 8 * 1024), ("geckodriver", 4 * 1024)] {
            write(
                home.path(),
                &format!("installed/{name}"),
                &"x".repeat(bytes),
            );
            files.push_str(&format!(
                "{}\n",
                home.path().join("installed").join(name).display()
            ));
        }
        // `-Qlq` is asked per package, so each package needs its own list.
        std::fs::write(
            fixture.join("files/firefox"),
            format!("{}\n", home.path().join("installed/firefox").display()),
        )
        .expect("files");
        std::fs::write(
            fixture.join("files/geckodriver"),
            format!("{}\n", home.path().join("installed/geckodriver").display()),
        )
        .expect("files");
        let _ = files;

        Self { home, bin, fixture }
    }

    pub fn run(&self, args: &[&str]) -> Output {
        collect(
            sweep_in(self.home.path())
                .env("PATH", &self.bin)
                .env("FIXTURE", &self.fixture)
                .env("MARKER", self.home.path().join("marker"))
                .args(args)
                .output()
                .expect("spawn sweep"),
        )
    }

    /// What the privilege stub was asked to run, one argument per line.
    pub fn elevator_calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.home.path().join("marker"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}
