//! The privilege boundary: how a user-scoped plan reaches root-owned paths.
//!
//! `sweep` refuses to run as root, and it should stay that way: the catalog, the
//! overlay and the state directory all resolve through `$HOME`, which belongs to
//! the invoking user. So system cleanup is two processes.
//!
//! 1. The user process plans normally. Reading `/var/cache/man` needs no
//!    privilege, and validation decides every item against a root pinned to
//!    uid 0 (`AllowedRoot::owned_by_root`).
//! 2. Only after consent, the same binary is re-executed through `run0` or
//!    `sudo` with one fixed argv — [`CHILD_COMMAND`] — and the plan arrives on
//!    **stdin**, never as shell text. No shell is involved, so no path can be
//!    word-split or expanded.
//!
//! The child does not trust the parent. It re-derives the allowlist from the
//! compiled-in catalog, refuses a rule id it does not know, and refuses a path
//! outside those roots. A user overlay cannot widen root deletion, because the
//! child never reads the overlay.
//!
//! The child also does not write the operation log. It reports outcomes on
//! stdout and the user process appends them, so root never opens a file inside
//! the user's state directory and the audit trail keeps one writer.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::funnel::{self, Mode, Outcome};
use crate::oplog::Action;
use crate::plan::{Plan, RuleId};
use crate::probe::FsProbe;
use crate::rules::{builtin, Kind, Privilege, Rule, RuleSet, Section, Source};
use crate::scan::Limits;
use crate::selection::Selection;
use crate::validate::{AllowedRoot, Policy, Reason, ValidateCtx};
use crate::Xdg;

/// The argv the elevated child is started with. One argument, and nothing from
/// the command line can add another.
pub const CHILD_COMMAND: &str = "__apply";

/// One item the parent asks the child to remove.
///
/// The path travels as hex because a path is bytes, not text: a lossy string
/// would silently address a different file. `dev`/`ino` travel with it so the
/// child can refuse a plan that went stale while the password prompt was open.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub rule: String,
    pub path_hex: String,
    pub dev: u64,
    pub ino: u64,
    pub is_dir: bool,
    pub bytes: u64,
}

/// The whole request: what to remove, and which session it belongs to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub cmd: String,
    pub session: String,
    pub items: Vec<Item>,
}

/// What the child did with one item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemResult {
    pub rule: String,
    pub path: String,
    pub path_hex: String,
    pub action: Action,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The child's answer, one result per item it was given.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reply {
    pub results: Vec<ItemResult>,
}

impl Reply {
    pub fn removed(&self) -> usize {
        self.results
            .iter()
            .filter(|result| result.action == Action::Removed)
            .count()
    }

    pub fn failed(&self) -> usize {
        self.results
            .iter()
            .filter(|result| result.action == Action::Failed)
            .count()
    }

    pub fn bytes(&self) -> u64 {
        self.results
            .iter()
            .filter(|result| result.action == Action::Removed)
            .map(|result| result.bytes)
            .sum()
    }
}

/// The root-owned parts of the catalog, as an allowlist.
///
/// Derived from the compiled-in packs, never from the overlay and never from
/// the parent's request. A system rule is included only when it deletes, is
/// declared `privilege = "root"`, lives in the `system` section, and names a
/// literal absolute root: a template would expand against whichever `$HOME` the
/// elevated child happens to inherit, and that is not a path the parent and the
/// child can agree on.
pub fn system_roots() -> Vec<AllowedRoot> {
    let Some(set) = system_pack() else {
        return Vec::new();
    };
    let Some(xdg) = synthetic_xdg() else {
        return Vec::new();
    };
    let mut roots: Vec<AllowedRoot> = Vec::new();
    for rule in set.rules() {
        if rule.section != Section::System || rule.privilege != Privilege::Root {
            continue;
        }
        // A disabled rule is not permission. The child must be able to explain
        // why a path is on its list, and "the catalog switched this off" is the
        // opposite of that.
        if !rule.enabled || !rule.kind.deletes() || !is_literal_root(rule.root.raw()) {
            continue;
        }
        let path = rule.expanded_root(&xdg);
        if roots.iter().any(|root| root.path == path) {
            continue;
        }
        roots.push(AllowedRoot::new(path).owned_by_root());
    }
    roots
}

/// The system pack alone, compiled.
///
/// Only one pack is read on purpose. The other packs describe `$HOME`, and
/// compiling them under the elevated child's environment would either fail
/// (a `{home}` root is a bare root) or mean something different than it did for
/// the parent. Neither is a decision the child should be making.
fn system_pack() -> Option<RuleSet> {
    let (name, body) = builtin::BUILTIN_PACKS
        .iter()
        .find(|(name, _)| *name == "rules/01-system.toml")?;
    let xdg = synthetic_xdg()?;
    RuleSet::from_sources(&[Source::new(*name, *body)], &xdg).ok()
}

/// The rule ids the child accepts. A request naming anything else is refused
/// whole rather than partly applied.
pub fn system_rule_ids() -> BTreeSet<String> {
    let Some(set) = system_pack() else {
        return BTreeSet::new();
    };
    set.rules()
        .iter()
        .filter(|rule| {
            rule.enabled
                && rule.section == Section::System
                && rule.privilege == Privilege::Root
                && rule.kind.deletes()
                // The kinds the child knows how to re-select. A new kind is not
                // accepted here by default: the list is the place where someone
                // decides whether the child can judge it on its own.
                && matches!(
                    rule.kind,
                    Kind::DirSweep
                        | Kind::DirAge
                        | Kind::FilePattern
                        | Kind::ToolCache
                        | Kind::HfCache
                        | Kind::PkgCache
                )
                && is_literal_root(rule.root.raw())
        })
        .map(|rule| rule.id.to_string())
        .collect()
}

fn is_literal_root(raw: &str) -> bool {
    raw.starts_with('/') && !raw.contains('{') && !raw.contains('*') && !raw.contains('?')
}

/// An `Xdg` whose only meaningful job is to satisfy the constructor.
///
/// Literal absolute roots never consult it, and a rule that does mention a base
/// is filtered out by [`is_literal_root`] before expansion, so this placeholder
/// cannot decide a path. It is deliberately not read from the environment: the
/// question "which home does the elevated child think it has" must not have an
/// answer that changes the allowlist.
fn synthetic_xdg() -> Option<Xdg> {
    Xdg::resolve(|key| match key {
        "HOME" => Some("/root".into()),
        _ => None,
    })
    .ok()
}

/// Runs one request as the elevated child.
///
/// The caller is the `__apply` subcommand, which has already refused to run
/// without uid 0. Every refusal is per item and reported, except an unknown rule
/// id or a malformed path, which refuse the request: a parent that invents
/// either is not one to take instructions from.
pub fn apply(request: &Request, probe: &dyn FsProbe) -> io::Result<Reply> {
    let roots = system_roots();
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no literal system roots in the compiled catalog",
        ));
    }
    let set = system_pack().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "the compiled system pack does not compile",
        )
    })?;
    let catalog: Vec<Rule> = set
        .rules()
        .iter()
        .filter(|rule| system_rule_ids().contains(rule.id.as_str()))
        .cloned()
        .collect();
    apply_with(request, probe, &roots, &catalog)
}

/// The part with no catalog in it, so a fixture root can exercise the boundary.
///
/// `apply` is the only caller in the shipped binary and it always passes the
/// compiled allowlist; this split exists so the tests can prove what happens to
/// a path that is not on it.
pub fn apply_with(
    request: &Request,
    probe: &dyn FsProbe,
    roots: &[AllowedRoot],
    catalog: &[Rule],
) -> io::Result<Reply> {
    let xdg = synthetic_xdg().ok_or_else(|| {
        io::Error::new(io::ErrorKind::Unsupported, "no usable HOME for validation")
    })?;

    let mut plan = Plan::new();
    let mut reply = Reply::default();
    let ctx = ValidateCtx {
        xdg: &xdg,
        probe,
        allowed: roots,
        policy: Policy::default(),
    };

    // Resolve every named rule before touching a path, then derive each rule's
    // selection once. Deriving per item would re-walk a cache for every path in
    // it; deriving from the request instead of from the rule would defeat the
    // point of the check.
    let mut named: std::collections::BTreeMap<&str, &Rule> = std::collections::BTreeMap::new();
    for item in &request.items {
        let Some(rule) = catalog.iter().find(|rule| rule.id.as_str() == item.rule) else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("rule {} is not a compiled system rule", item.rule),
            ));
        };
        named.insert(item.rule.as_str(), rule);
    }

    let now = funnel::now_unix();
    let limits = Limits::default();
    let selections: std::collections::BTreeMap<&str, Selection> = named
        .iter()
        .map(|(id, rule)| (*id, Selection::derive(rule, &xdg, now, &limits, probe)))
        .collect();

    for item in &request.items {
        let path = match decode_path(&item.path_hex) {
            Some(path) => path,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a planned path is not valid hex",
                ))
            }
        };
        let rule = RuleId::new(item.rule.clone())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;

        // The parent planned one inode; anything else at this path now is a
        // different file, and the plan no longer describes it.
        match probe.symlink_metadata(&path) {
            Ok(meta) if meta.dev == item.dev && meta.ino == item.ino => {}
            Ok(_) => {
                reply.results.push(refusal(
                    item,
                    &path,
                    Action::Skipped,
                    Reason::RaceChanged,
                    None,
                ));
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                reply.results.push(refusal(
                    item,
                    &path,
                    Action::Skipped,
                    Reason::AlreadyGone,
                    None,
                ));
                continue;
            }
            Err(error) => {
                reply.results.push(ItemResult {
                    rule: item.rule.clone(),
                    path: display(&path),
                    path_hex: hex(path.as_os_str().as_encoded_bytes()),
                    action: Action::Skipped,
                    bytes: 0,
                    code: Some("probe_unknown".to_string()),
                    detail: Some(error.to_string()),
                });
                continue;
            }
        }

        // Validation first, then selection. A path that is a symlink or is owned
        // by someone else has a more useful reason than "not selected", and the
        // selection set was derived from a walk that never includes those. What
        // only the rule can answer is the second gate: is this one of the files
        // the rule names?
        match plan.push(&path, &rule, &ctx) {
            Ok(_) => {
                let selected = selections
                    .get(item.rule.as_str())
                    .is_some_and(|selection| selection.admits(&path));
                if !selected {
                    plan.forget(&path);
                    reply.results.push(refusal(
                        item,
                        &path,
                        Action::Skipped,
                        Reason::NotSelected,
                        None,
                    ));
                }
            }
            Err(reason) => {
                reply
                    .results
                    .push(refusal(item, &path, Action::Skipped, reason, None));
            }
        }
    }

    plan.finish();
    let applied = funnel::apply(&plan, probe, Mode::Apply, &request.cmd, None);
    for result in applied.results {
        let (path, path_hex) = encode_path(&result.path);
        reply.results.push(ItemResult {
            rule: result.rule.to_string(),
            path,
            path_hex,
            action: match &result.outcome {
                Outcome::Removed { .. } => Action::Removed,
                Outcome::WouldRemove { .. } => Action::WouldRemove,
                Outcome::Skipped(_) => Action::Skipped,
                Outcome::Failed { .. } => Action::Failed,
            },
            bytes: match &result.outcome {
                Outcome::Removed { bytes } | Outcome::WouldRemove { bytes } => *bytes,
                _ => 0,
            },
            code: match &result.outcome {
                Outcome::Skipped(reason) => Some(reason.code().to_string()),
                Outcome::Failed { .. } => Some("syscall".to_string()),
                _ => None,
            },
            detail: match &result.outcome {
                Outcome::Failed { message, .. } => Some(message.clone()),
                Outcome::Skipped(reason) => Some(reason.to_string()),
                _ => None,
            },
        });
    }

    Ok(reply)
}

fn refusal(
    item: &Item,
    path: &Path,
    action: Action,
    reason: Reason,
    detail: Option<String>,
) -> ItemResult {
    ItemResult {
        rule: item.rule.clone(),
        path: display(path),
        path_hex: hex(path.as_os_str().as_encoded_bytes()),
        action,
        bytes: 0,
        code: Some(reason.code().to_string()),
        detail: detail.or_else(|| Some(reason.to_string())),
    }
}

/// How the parent reaches root.
pub trait Elevator {
    /// Runs the child with `request` on its stdin and returns what it reported.
    fn run(&self, request: &Request) -> io::Result<Reply>;
}

/// The real one: `run0` when systemd provides it, `sudo` otherwise.
///
/// Both are invoked with `--` before a fixed argv, so no option and no shell
/// metacharacter can be introduced by a path. The plan goes on stdin; the
/// password prompt does not, because both tools read the controlling terminal
/// directly.
#[derive(Debug, Clone)]
pub struct SystemElevator {
    program: PathBuf,
}

impl SystemElevator {
    /// Finds an elevater, or says which two were missing.
    pub fn discover() -> io::Result<Self> {
        for candidate in ["run0", "sudo"] {
            if let Some(path) = which(candidate) {
                return Ok(Self { program: path });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "neither run0 nor sudo is installed; system caches need one of them",
        ))
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    /// The exact argv, exposed so a test can assert there is no shell in it.
    pub fn argv(&self) -> io::Result<Vec<std::ffi::OsString>> {
        let exe = std::env::current_exe()?;
        Ok(vec![
            self.program.clone().into_os_string(),
            "--".into(),
            exe.into_os_string(),
            CHILD_COMMAND.into(),
        ])
    }
}

impl Elevator for SystemElevator {
    fn run(&self, request: &Request) -> io::Result<Reply> {
        let mut argv = self.argv()?;
        let program = argv.remove(0);
        let mut child = Command::new(program)
            .args(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;

        let body = serde_json::to_vec(request)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("the elevated child has no stdin"))?;
            stdin.write_all(&body)?;
            // Dropping the handle closes the pipe, which is what tells the child
            // the request is complete.
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "the elevated child exited with {}",
                output.status
            )));
        }
        parse_reply(&output.stdout)
    }
}

/// One elevated `pacman` transaction, as it happened.
///
/// A package removal is not a file deletion: pacman owns the transaction, the
/// scriptlets and the database, and the honest thing to do is run it and report
/// what it said. This type carries the argv that ran, so a caller can show it
/// and a test can assert there is no shell in it.
#[derive(Debug, Clone)]
pub struct PackageRun {
    pub argv: Vec<String>,
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl PackageRun {
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// The exact argv for `pacman -Rs` through an elevator.
///
/// The package name is the only thing that varies, and it has already been
/// checked against the installed set; this function re-checks the one property
/// that matters — no name may begin with `-` — because an option injected here
/// would be an option injected as root.
pub fn package_argv(program: &Path, names: &[String]) -> io::Result<Vec<std::ffi::OsString>> {
    if names.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no packages named",
        ));
    }
    for name in names {
        if name.is_empty() || name.starts_with('-') || name.contains('/') || name.contains(' ') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`{name}` is not a package name"),
            ));
        }
    }
    let mut argv = vec![
        program.as_os_str().to_os_string(),
        "--".into(),
        // Unqualified on purpose: `run0` and `sudo` resolve it in their own
        // root-controlled `PATH`, so a user-writable directory earlier in the
        // user's `PATH` cannot become the root package manager.
        "pacman".into(),
        "-Rs".into(),
        "--noconfirm".into(),
    ];
    argv.extend(names.iter().map(std::ffi::OsString::from));
    Ok(argv)
}

impl SystemElevator {
    /// Removes `names` with `pacman -Rs`, as root, and reports what it said.
    ///
    /// `-Rs` rather than `-Rns`: a configuration file the user edited is kept as
    /// `.pacsave`, which is the one thing a package manager can preserve for a
    /// file it no longer owns.
    pub fn run_pacman(&self, names: &[String]) -> io::Result<PackageRun> {
        let argv = package_argv(&self.program, names)?;
        let mut command = Command::new(&argv[0]);
        command.args(&argv[1..]);
        let output = command.output()?;
        Ok(PackageRun {
            argv: argv
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

fn parse_reply(stdout: &[u8]) -> io::Result<Reply> {
    let text = std::str::from_utf8(stdout)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut reply = Reply::default();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let result: ItemResult = serde_json::from_str(line)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        reply.results.push(result);
    }
    Ok(reply)
}

/// Reads a request from a reader, runs it, and writes one JSON line per item.
///
/// This is the body of `sweep __apply`; it is separate so the subcommand itself
/// stays a three-line refusal plus a call.
pub fn run_child<R: Read, W: Write>(
    input: R,
    output: &mut W,
    probe: &dyn FsProbe,
) -> io::Result<()> {
    let request: Request = serde_json::from_reader(input)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let reply = apply(&request, probe)?;
    for result in &reply.results {
        let line = serde_json::to_vec(result)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        output.write_all(&line)?;
        output.write_all(b"\n")?;
    }
    output.flush()
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn encode_path(path: &Path) -> (String, String) {
    let bytes = path.as_os_str().as_encoded_bytes();
    (display(path), hex(bytes))
}

/// Encodes raw path bytes as lowercase hex for stdin IPC.
///
/// ```
/// use std::path::Path;
/// use sweep_core::privilege::{decode_path, hex};
///
/// let encoded = hex(b"/var/cache/man");
/// assert_eq!(decode_path(&encoded).as_deref(), Some(Path::new("/var/cache/man")));
/// ```
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(nibble(byte >> 4));
        out.push(nibble(byte & 0x0f));
    }
    out
}

fn nibble(value: u8) -> char {
    char::from(if value < 10 {
        b'0' + value
    } else {
        b'a' + value - 10
    })
}

pub fn decode_path(hex: &str) -> Option<PathBuf> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let high = high_nibble(pair[0])?;
        let low = high_nibble(pair[1])?;
        bytes.push((high << 4) | low);
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
}

fn high_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The `Request` for a set of plan items, or `None` when none needs root.
pub fn request_from(
    plan: &Plan,
    privileged: impl Fn(&str) -> bool,
    cmd: &str,
    session: &str,
) -> Option<Request> {
    let items: Vec<Item> = plan
        .items()
        .iter()
        .filter(|item| privileged(item.rule().as_str()))
        .map(|item| Item {
            rule: item.rule().to_string(),
            path_hex: hex(item.path().as_os_str().as_encoded_bytes()),
            dev: item.dev(),
            ino: item.ino(),
            is_dir: item.is_dir(),
            bytes: item.bytes(),
        })
        .collect();
    if items.is_empty() {
        return None;
    }
    Some(Request {
        cmd: cmd.to_string(),
        session: session.to_string(),
        items,
    })
}

#[cfg(test)]
mod tests;
