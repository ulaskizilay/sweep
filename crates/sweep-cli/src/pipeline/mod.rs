//! `sweep clean`, `purge`, `installer`, `aur` — plan, confirm, apply.
//!
//! Every one of them is the same pipeline with a different [`Scope`]: which
//! sections it owns when the user names none, and the command name that appears
//! in messages, in the plan hash's session and in the operation log. Keeping one
//! implementation is the point - a second copy of the consent gate is a second
//! place for it to be wrong.
//!
//! The command is two-phase on purpose. [`build`] decides what could go: it
//! loads the catalog, decides which rules apply to this machine, walks their
//! roots and validates every candidate through [`sweep_core::Plan::push`]. It
//! never writes. Only after that plan exists, and only with consent, does
//! [`sweep_core::funnel::apply`] touch the filesystem — in [`Mode::Apply`] for a
//! real run, in [`Mode::DryRun`] when the user asked for a preview.
//!
//! Consent is explicit: `--yes` for scripts, an interactive prompt otherwise,
//! and a refusal when stdin is not a terminal. A refusal deletes nothing and
//! writes nothing, not even the operation log, for the same reason a dry run
//! does: "there is no record of this run" is better than "the plan directory now
//! exists because someone asked a question".
//!
//! The shape of the run matters more than the output. A rule is skipped for a
//! reason the user can act on (declared disabled, needs privilege, its tool is
//! not installed, its root is absent), and a rule whose scan did not complete is
//! skipped **entirely** rather than partially planned: a half-seen directory
//! tree is exactly the case where "the newest file is old" is a lie.
//!
//! `dir-age` keeps a whole subtree only when every entry in it - including
//! nested files, and including anything the walker deliberately left alone - is
//! older than the cutoff. A single fresh file, a symlink or an excluded child
//! keeps the subtree.

use std::collections::{BTreeMap, BTreeSet};

mod build;
mod execute;
mod render;
#[cfg(test)]
mod tests;

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::format::human_bytes;
use crate::progress::Progress;
use serde::Serialize;
use sweep_core::fs_facts::MountTable;
use sweep_core::oplog::{encode_path, rfc3339, session_id, Action, Oplog, Record};
use sweep_core::privilege::{self, Elevator, SystemElevator};
use sweep_core::probe::{FsProbe, RealProbe};
use sweep_core::rules::{Kind, Privilege, RuleSet, Section};
use sweep_core::scan::Limits;
use sweep_core::versions;
use sweep_core::{funnel, Mode, Plan, Xdg};

use self::build::{build, summarise_sections};
use self::render::render;
/// Which sections a command owns when the user does not name any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sections {
    /// Everything `clean` owns: the catalog minus the sections that belong to a
    /// command of their own, and minus the opt-in ones.
    ///
    /// A bare `sweep clean` must not walk the user's project directories. Those
    /// belong to `purge`, which asks about them and explains what a manifest is
    /// doing there.
    Clean,
    /// Exactly one section: `purge` owns `project-artifacts`, and so on.
    Assigned(Section),
}

/// One command's view of the pipeline.
#[derive(Debug, Clone, Copy)]
pub struct Scope {
    /// `clean`, `purge`, … Also the operation-log `cmd` field and the session
    /// prefix, so `sweep history` can separate them later.
    pub command: &'static str,
    sections: Sections,
}

impl Scope {
    pub const CLEAN: Scope = Scope {
        command: "clean",
        sections: Sections::Clean,
    };

    pub const PURGE: Scope = Scope {
        command: "purge",
        sections: Sections::Assigned(Section::ProjectArtifacts),
    };

    pub const AUR: Scope = Scope {
        command: "aur",
        sections: Sections::Assigned(Section::Aur),
    };

    pub const INSTALLER: Scope = Scope {
        command: "installer",
        sections: Sections::Assigned(Section::Installers),
    };

    /// The sections this run may touch.
    ///
    /// An explicit `--only` wins over the command's own list: `clean --only
    /// project-artifacts` is a user asking for the sweep by name, and
    /// `purge --only` does not exist because `purge` owns one section.
    fn sections(self, only: &[Section]) -> Vec<Section> {
        if !only.is_empty() {
            return only.to_vec();
        }
        match self.sections {
            Sections::Assigned(section) => vec![section],
            Sections::Clean => Section::ALL
                .iter()
                .copied()
                .filter(|section| !section.is_opt_in() && section.command().is_none())
                .collect(),
        }
    }
}

/// Why a rule contributed nothing. Machine-readable for `--json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Planned,
    ReportOnly,
    DeclaredDisabled,
    /// A section that is only swept when the user names it (`--only`).
    OptIn,
    /// A section owned by another command (`project-artifacts` by `purge`).
    CommandScoped,
    MissingRequirement,
    NotPresent,
    NotADirectory,
    SymlinkedRoot,
    Unreadable,
    ScanIncomplete,
    /// A `versions` rule could not tell which entry the launcher uses.
    KeepLinkUnknown,
    Empty,
}

impl Status {
    pub(super) fn is_skip(self) -> bool {
        !matches!(self, Status::Planned | Status::ReportOnly)
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Status::Planned => "planned",
            Status::ReportOnly => "report-only",
            Status::DeclaredDisabled => "disabled by the catalog",
            Status::OptIn => "opt-in section, not selected",
            Status::CommandScoped => "belongs to another command",
            Status::MissingRequirement => "tool not installed",
            Status::NotPresent => "path not present",
            Status::NotADirectory => "not a directory",
            Status::SymlinkedRoot => "rule root is a symlink",
            Status::Unreadable => "permission denied",
            Status::ScanIncomplete => "scan incomplete; nothing planned",
            Status::KeepLinkUnknown => "launcher unknown; nothing planned",
            Status::Empty => "nothing to remove",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct RuleRun {
    pub(super) id: String,
    pub(super) section: &'static str,
    pub(super) kind: &'static str,
    pub(super) status: Status,
    /// Candidates handed to the plan (after validation).
    pub(super) items: usize,
    /// Candidates the policy refused.
    pub(super) refused: usize,
    /// Bytes the plan would reclaim.
    pub(super) bytes: u64,
    /// Bytes visited, including entries that were not planned.
    pub(super) scanned_bytes: u64,
    /// Paths the user's ignore file protected, so the report can confirm the
    /// line took effect instead of leaving the user to guess.
    pub(super) ignored: usize,
    /// Repositories a scanner refused to judge because part of the tree was
    /// unreadable. Empty for every kind but `hf-cache`.
    pub(super) preserved: Vec<String>,
    pub(super) detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct SectionRun {
    pub(super) section: &'static str,
    pub(super) rules: usize,
    pub(super) items: usize,
    pub(super) refused: usize,
    pub(super) bytes: u64,
}

#[derive(Debug, Serialize, Default)]
pub(super) struct FunnelReport {
    /// Items removed (or that would be removed) at the final sink.
    pub(super) removed: usize,
    pub(super) would_remove: usize,
    pub(super) skipped: usize,
    pub(super) failed: usize,
    pub(super) bytes: u64,
    pub(super) skip_codes: Vec<SkipCode>,
}

impl FunnelReport {
    /// `removed` and `would_remove` are disjoint: exactly one of them is
    /// non-zero, and which one is decided by the mode, not by the data.
    fn of(report: &funnel::Report, mode: Mode) -> Self {
        Self {
            removed: if mode.is_dry_run() {
                0
            } else {
                report.removed()
            },
            would_remove: if mode.is_dry_run() {
                report.would_remove()
            } else {
                0
            },
            skipped: report.skipped,
            failed: report.failed,
            bytes: report.removed_bytes,
            skip_codes: report
                .skip_codes()
                .into_iter()
                .map(|(code, count)| SkipCode {
                    code: code.to_string(),
                    count,
                })
                .collect(),
        }
    }
}

impl FunnelReport {
    /// Adds the elevated half to the user half, so the summary counts one run.
    fn merge(&mut self, other: &FunnelReport) {
        self.removed += other.removed;
        self.would_remove += other.would_remove;
        self.skipped += other.skipped;
        self.failed += other.failed;
        self.bytes = self.bytes.saturating_add(other.bytes);
        for code in &other.skip_codes {
            match self
                .skip_codes
                .iter_mut()
                .find(|seen| seen.code == code.code)
            {
                Some(seen) => seen.count += code.count,
                None => self.skip_codes.push(SkipCode {
                    code: code.code.clone(),
                    count: code.count,
                }),
            }
        }
        self.skip_codes
            .sort_by(|left, right| left.code.cmp(&right.code));
    }

    /// Records `count` items that were never attempted, under one reason.
    ///
    /// "Not elevated" is a decision, not a syscall failure, so it belongs with
    /// the other skips: the ledger says what happened to every planned item
    /// without pretending the attempt was made.
    fn count_skips(&mut self, code: &'static str, count: usize) {
        self.skipped += count;
        match self.skip_codes.iter_mut().find(|seen| seen.code == code) {
            Some(seen) => seen.count += count,
            None => self.skip_codes.push(SkipCode {
                code: code.to_string(),
                count,
            }),
        }
        self.skip_codes
            .sort_by(|left, right| left.code.cmp(&right.code));
    }

    /// The same shape, built from what the elevated child reported.
    fn of_reply(reply: &privilege::Reply) -> Self {
        let mut out = Self::default();
        for result in &reply.results {
            match result.action {
                Action::Removed => {
                    out.removed += 1;
                    out.bytes = out.bytes.saturating_add(result.bytes);
                }
                Action::WouldRemove => out.would_remove += 1,
                // The elevation reply never carries this: only `analyze` moves
                // an entry to the trash, and it does so in this process. The arm
                // exists because the enum is shared, and counting a move as a
                // removal is true about the space and false about nothing.
                Action::Trashed => {
                    out.removed += 1;
                    out.bytes = out.bytes.saturating_add(result.bytes);
                }
                // Only `optimize` rebuilds an index, and it does so in this
                // process; the arm keeps the shared enum exhaustive.
                Action::Rebuilt => out.removed += 1,
                Action::Failed => out.failed += 1,
                Action::Skipped => {
                    out.skipped += 1;
                    let code = result.code.clone().unwrap_or_else(|| "unknown".to_string());
                    match out.skip_codes.iter_mut().find(|seen| seen.code == code) {
                        Some(seen) => seen.count += 1,
                        None => out.skip_codes.push(SkipCode { code, count: 1 }),
                    }
                }
            }
        }
        out.skip_codes
            .sort_by(|left, right| left.code.cmp(&right.code));
        out
    }
}

#[derive(Debug, Serialize)]
pub(super) struct SkipCode {
    /// Owned because the elevated child reports codes this process never
    /// contains as a literal.
    pub(super) code: String,
    pub(super) count: usize,
}

/// What happened to the root-owned half of the plan.
#[derive(Debug, Serialize)]
pub(super) struct ElevationReport {
    /// `applied`, `declined`, `unavailable` or `failed`.
    status: &'static str,
    requested: usize,
    pub(super) bytes: u64,
    pub(super) detail: Option<String>,
}

/// Where this run's rows went. Absent from a dry run, which logs nothing.
#[derive(Debug, Serialize)]
pub(super) struct LogRef {
    pub(super) session: String,
    pub(super) path: String,
}

/// Why the policy refused candidates, grouped by rule and reason.
#[derive(Debug, Serialize)]
pub(super) struct Refusal {
    pub(super) rule: String,
    pub(super) code: &'static str,
    pub(super) count: usize,
}

#[derive(Debug, Serialize)]
pub(super) struct PipelineReport {
    pub(super) command: &'static str,
    pub(super) mode: &'static str,
    pub(super) plan_hash: String,
    pub(super) sections: Vec<SectionRun>,
    pub(super) rules: Vec<RuleRun>,
    pub(super) refusals: Vec<Refusal>,
    pub(super) funnel: FunnelReport,
    /// Present only when the plan contained root-owned items.
    pub(super) elevation: Option<ElevationReport>,
    pub(super) log: Option<LogRef>,
    pub(super) totals: Totals,
    /// Things a user must know before trusting the numbers above.
    pub(super) notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct Totals {
    pub(super) rules: usize,
    pub(super) planned: usize,
    pub(super) skipped: usize,
    pub(super) items: usize,
    pub(super) refused: usize,
    pub(super) bytes: u64,
}

#[derive(Debug, clap::Args)]
pub(crate) struct PlanArgs {
    /// Show the plan and stop: no deletion, no operation-log entry.
    #[arg(long, conflicts_with_all = ["yes", "expect_plan"])]
    dry_run: bool,

    /// Apply the plan without asking. Required when stdin is not a terminal.
    #[arg(long)]
    yes: bool,

    /// Apply only if the planned rule and path set matches the dry-run hash.
    #[arg(long, value_name = "HASH")]
    expect_plan: Option<String>,
}

pub fn run(
    scope: Scope,
    json: bool,
    verbose: u8,
    only: &[Section],
    args: &PlanArgs,
    privileged: bool,
) -> ExitCode {
    let command = scope.command;
    let xdg = match Xdg::from_env() {
        Ok(xdg) => xdg,
        Err(error) => {
            eprintln!("sweep {command}: {error}");
            return ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT);
        }
    };

    let set = match RuleSet::load(&xdg) {
        Ok(set) => set,
        Err(errors) => {
            eprintln!(
                "sweep {command}: {} load {} refused; run `sweep rules verify` for details",
                errors.len(),
                if errors.len() == 1 { "error" } else { "errors" }
            );
            for error in &errors {
                eprintln!("  {error}");
            }
            return ExitCode::from(crate::EXIT_INVALID_RULES);
        }
    };

    // A malformed ignore file refuses the run instead of being skipped: the user
    // wrote it to protect something, and sweeping past a typo is the one outcome
    // they would not expect.
    let ignore = match sweep_core::ignore::Ignore::load(&xdg) {
        Ok(ignore) => ignore,
        Err(error) => {
            eprintln!("sweep {command}: {error}");
            eprintln!(
                "  fix {} and run again; nothing was planned",
                if error.line == 0 {
                    "the file"
                } else {
                    "that line, or delete it"
                }
            );
            return ExitCode::from(crate::EXIT_INVALID_RULES);
        }
    };

    let mounts = match MountTable::load() {
        Ok(mounts) => mounts,
        Err(error) => {
            eprintln!("sweep {command}: cannot read the mount table: {error}");
            return ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT);
        }
    };

    let probe = match RealProbe::new() {
        Ok(probe) => probe.with_open_scan(),
        Err(error) => {
            eprintln!("sweep {command}: cannot probe this filesystem: {error}");
            return ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT);
        }
    };

    let mode = if args.dry_run {
        Mode::DryRun
    } else {
        Mode::Apply
    };
    // The walk can take a minute on a full cache. On a terminal it keeps one
    // line on stderr, which is cleared before any of the output below starts.
    let progress = Progress::new(json);
    let Built {
        mut plan,
        mut report,
    } = build(
        scope,
        &set,
        &xdg,
        &probe,
        &mounts,
        only,
        &Limits::default(),
        mode,
        &ignore,
        Some(&progress),
    );
    progress.finish();

    // Which rules the elevated child may act on. Derived from the loaded
    // catalog rather than from the plan, so an overlay rule can never be sent
    // to a process that would refuse it anyway.
    let privileged_rules = privileged_rule_ids(&set);

    if mode.is_dry_run() {
        // The preview covers the whole plan, including the root-owned half: a
        // dry run that hid half the items because they need a password would
        // report a total that is not the plan.
        let preview = funnel::apply(&plan, &probe, Mode::DryRun, command, None);
        report.funnel = FunnelReport::of(&preview, mode);
        let (root_plan, _) = plan.split(|item| privileged_rules.contains(item.rule().as_str()));
        if !root_plan.is_empty() {
            let requested = root_plan.len();
            let bytes = root_plan.total_bytes();
            report.elevation = Some(ElevationReport {
                status: "not_attempted",
                requested,
                bytes,
                detail: Some("a dry run never elevates".to_string()),
            });
            report.notes.push(format!(
                "{requested} of the planned items ({}) are root-owned; applying them needs \
                 `--privileged` or a yes at the prompt",
                human_bytes(bytes)
            ));
        }
        return finish(json, verbose, &report, 0);
    }

    if !matches_expected_plan(command, &plan, args.expect_plan.as_deref()) {
        return ExitCode::from(crate::EXIT_PLAN_CHANGED);
    }

    // An empty plan is not a question worth asking, and it must not create the
    // state directory: nothing happened, so nothing is recorded.
    if plan.is_empty() {
        return finish(json, verbose, &report, 0);
    }

    match confirm(command, &plan, &report, args.yes) {
        Consent::Granted => {}
        Consent::Declined(message) => {
            eprintln!("sweep {command}: {message}");
            return ExitCode::from(crate::EXIT_DECLINED);
        }
    }

    // The prompt is a window, and a version launcher is a symlink an update
    // moves. Read it once more now that the answer is in: a re-pointed link
    // changes no inode, so the funnel's `st_dev`/`st_ino` re-check cannot catch
    // it. Whatever it names now leaves the plan.
    withdraw_live_versions(&mut plan, &mut report, &set, &xdg, &probe);
    if !matches_expected_plan(command, &plan, args.expect_plan.as_deref()) {
        return ExitCode::from(crate::EXIT_PLAN_CHANGED);
    }
    if plan.is_empty() {
        // Everything the user confirmed was withdrawn, so nothing happened and
        // nothing is recorded. Same rule as a plan that was empty to begin with.
        return finish(json, verbose, &report, 0);
    }

    let session = session_id(command);
    let log_path = xdg.state_dir().join("operations.jsonl");
    let mut oplog = match Oplog::open(&xdg.state_dir(), session.clone()) {
        Ok(log) => {
            report.log = Some(LogRef {
                session: session.clone(),
                path: log.path().display().to_string(),
            });
            Some(log)
        }
        Err(error) => {
            // Bounded cleanup does not stop because the audit trail is missing;
            // the report says so instead of pretending the run was recorded.
            report.notes.push(format!(
                "the operation log at {} could not be opened ({error}); this run is not recorded",
                log_path.display()
            ));
            None
        }
    };

    // The two halves are applied differently. User items go through the funnel
    // in this process; root items go through the privilege boundary. A root item
    // is never attempted as the user, because `EACCES` would then be reported as
    // a syscall failure when it is a permission boundary doing its job.
    let (root_plan, user_plan) = plan.split(|item| privileged_rules.contains(item.rule().as_str()));

    let applied = funnel::apply(&user_plan, &probe, Mode::Apply, command, oplog.as_mut());
    let mut funnel_report = FunnelReport::of(&applied, mode);
    let mut code = if applied.failed > 0 {
        eprintln!(
            "sweep {command}: {} items could not be removed and were left in place; \
             the operation log has the reason for each",
            applied.failed
        );
        1
    } else {
        0
    };

    if !root_plan.is_empty() {
        let requested = root_plan.len();
        let bytes = root_plan.total_bytes();
        match elevate_consent(command, requested, bytes, privileged) {
            Elevation::Granted => match SystemElevator::discover() {
                Ok(elevator) => {
                    let outcome = apply_root(
                        command,
                        &root_plan,
                        &privileged_rules,
                        &session,
                        &elevator,
                        oplog.as_mut(),
                    );
                    match outcome {
                        Ok(elevated) => {
                            if elevated.failed > 0 {
                                eprintln!(
                                    "sweep {command}: {} root-owned items could not be removed; \
                                     the operation log has the reason for each",
                                    elevated.failed
                                );
                                code = 1;
                            }
                            if elevated.removed > 0 {
                                report.notes.push(format!(
                                    "{} of {requested} root-owned items ({}) were removed as root",
                                    elevated.removed,
                                    human_bytes(elevated.bytes)
                                ));
                            }
                            let status = if elevated.failed > 0 {
                                "failed"
                            } else if elevated.removed == 0 {
                                // Nothing failed and nothing was removed: the
                                // child re-validated and refused. That is the
                                // boundary working, not a syscall error.
                                "refused"
                            } else {
                                "applied"
                            };
                            funnel_report.merge(&elevated);
                            report.elevation = Some(ElevationReport {
                                status,
                                requested,
                                bytes,
                                detail: None,
                            });
                        }
                        Err(error) => {
                            eprintln!(
                                "sweep {command}: {requested} root-owned items were left in place: \
                                 elevation did not run ({error})"
                            );
                            skip_unattempted(
                                oplog.as_mut(),
                                command,
                                &root_plan,
                                "elevation_failed",
                            );
                            funnel_report.count_skips("elevation_failed", requested);
                            report.notes.push(format!(
                                "{requested} root-owned items ({}) were left in place because \
                                 elevation did not run: {error}",
                                human_bytes(bytes)
                            ));
                            report.elevation = Some(ElevationReport {
                                status: "failed",
                                requested,
                                bytes,
                                detail: Some(error.to_string()),
                            });
                            code = 1;
                        }
                    }
                }
                Err(error) => {
                    eprintln!("sweep {command}: {error}");
                    skip_unattempted(oplog.as_mut(), command, &root_plan, "elevation_unavailable");
                    funnel_report.count_skips("elevation_unavailable", requested);
                    report.notes.push(format!(
                        "{requested} root-owned items ({}) were left in place: {error}",
                        human_bytes(bytes)
                    ));
                    report.elevation = Some(ElevationReport {
                        status: "unavailable",
                        requested,
                        bytes,
                        detail: Some(error.to_string()),
                    });
                    if privileged {
                        // The user asked for the system half explicitly; not
                        // delivering it is a failure, not a quiet partial run.
                        code = 1;
                    }
                }
            },
            Elevation::Declined(message) => {
                skip_unattempted(oplog.as_mut(), command, &root_plan, "not_elevated");
                funnel_report.count_skips("not_elevated", requested);
                report.notes.push(format!(
                    "{requested} root-owned items ({}) were left in place: {message}",
                    human_bytes(bytes)
                ));
                report.elevation = Some(ElevationReport {
                    status: "declined",
                    requested,
                    bytes,
                    detail: Some(message),
                });
            }
        }
    }
    report.funnel = funnel_report;

    // Drop the handle before reporting so a buffered record cannot outlive the
    // summary that says the log was written.
    drop(oplog);
    finish(json, verbose, &report, code)
}

/// The rule ids whose items belong to the elevated child.
pub(super) fn privileged_rule_ids(set: &RuleSet) -> BTreeSet<String> {
    set.rules()
        .iter()
        .filter(|rule| rule.privilege == Privilege::Root)
        .map(|rule| rule.id.to_string())
        .collect()
}

/// Withdraws the version entries the launcher names *now*, after consent.
///
/// The plan is built before the confirmation prompt, and the launcher is a
/// symlink an update moves. The funnel re-checks `st_dev`/`st_ino`, which
/// catches a swapped path but not a re-pointed link: every version entry keeps
/// its inode while the entry in use changes. So the launcher is read once more
/// between the answer and the first unlink, and whatever it names leaves the
/// plan. A rule whose launcher can no longer be read withdraws everything it
/// planned, because the answer the plan was built from is gone.
pub(super) fn withdraw_live_versions(
    plan: &mut Plan,
    report: &mut PipelineReport,
    set: &RuleSet,
    xdg: &Xdg,
    probe: &dyn FsProbe,
) {
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut unknown: BTreeSet<String> = BTreeSet::new();
    let mut withdrawn = 0usize;
    let mut bytes = 0u64;

    for rule in set.rules() {
        if rule.kind != Kind::Versions {
            continue;
        }
        let Some(keep_link) = rule.keep_link.as_ref().map(|link| link.expand(xdg)) else {
            continue;
        };
        let planned: Vec<(PathBuf, u64)> = plan
            .items()
            .iter()
            .filter(|item| item.rule() == &rule.id)
            .map(|item| (item.path().to_path_buf(), item.bytes()))
            .collect();
        if planned.is_empty() {
            continue;
        }

        // A path can be named twice when a glob root resolves to nested
        // directories, so the withdrawal is collected before it is applied.
        let mut drop: BTreeMap<PathBuf, u64> = BTreeMap::new();
        match rule.expanded_roots(xdg) {
            Ok(roots) => {
                for root in &roots {
                    match versions::live_entry(root, &keep_link, probe) {
                        Ok(live) => {
                            for (path, size) in &planned {
                                if path == &live || path.starts_with(&live) {
                                    drop.insert(path.clone(), *size);
                                }
                            }
                        }
                        Err(_) => {
                            // This root's answer is gone; keep everything it
                            // contributed rather than guess which entry is live.
                            unknown.insert(rule.id.to_string());
                            for (path, size) in &planned {
                                if path.starts_with(root) {
                                    drop.insert(path.clone(), *size);
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {
                // The pattern resolved when the plan was built and does not
                // now. Unknown never deletes.
                unknown.insert(rule.id.to_string());
                drop.extend(planned.iter().cloned());
            }
        }
        if drop.is_empty() {
            continue;
        }

        let rule_withdrawn = drop.len();
        let rule_bytes: u64 = drop.values().sum();
        for path in drop.keys() {
            plan.forget(path);
        }
        withdrawn += rule_withdrawn;
        bytes += rule_bytes;
        touched.insert(rule.id.to_string());

        if let Some(run) = report
            .rules
            .iter_mut()
            .find(|run| run.id == rule.id.as_str())
        {
            let remaining: Vec<u64> = plan
                .items()
                .iter()
                .filter(|item| item.rule().as_str() == run.id)
                .map(|item| item.bytes())
                .collect();
            run.items = remaining.len();
            run.bytes = remaining.iter().sum();
            let note = if unknown.contains(&rule.id.to_string()) {
                "the launcher could not be read after you answered, so nothing this rule \
                 planned is removed"
                    .to_string()
            } else if run.items == 0 {
                "the launcher now names the entry this rule planned, so it stays in place"
                    .to_string()
            } else {
                format!(
                    "{rule_withdrawn} {} withdrawn because the launcher moved while the prompt \
                     was open",
                    if rule_withdrawn == 1 {
                        "entry was"
                    } else {
                        "entries were"
                    }
                )
            };
            if run.items == 0 {
                run.status = if unknown.contains(&rule.id.to_string()) {
                    Status::KeepLinkUnknown
                } else {
                    Status::Empty
                };
            }
            run.detail = Some(match run.detail.take() {
                Some(detail) => format!("{detail}; {note}"),
                None => note,
            });
        }
    }

    if withdrawn == 0 {
        return;
    }

    plan.finish();
    report.plan_hash = plan.hash().to_string();
    report.sections = summarise_sections(&report.rules);
    report.totals.planned = report
        .rules
        .iter()
        .filter(|run| run.status == Status::Planned)
        .count();
    report.totals.skipped = report
        .rules
        .iter()
        .filter(|run| run.status.is_skip())
        .count();
    report.totals.items = plan.len();
    report.totals.bytes = plan.total_bytes();
    report.notes.push(format!(
        "{withdrawn} planned {} ({}) left in place: the launcher changed while the prompt was open",
        if withdrawn == 1 {
            "item was"
        } else {
            "items were"
        },
        human_bytes(bytes)
    ));
    if !unknown.is_empty() {
        report.notes.push(format!(
            "the launcher for {} could not be read after you answered, so nothing it planned is \
             removed",
            unknown.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
}

/// Hands the root-owned half to the elevated child and folds its answer in.
///
/// Separate from `run` so a test can drive the boundary with a fake elevator:
/// the real one would ask for a password, and the interesting assertion — that
/// the request names only root items and that the reply reaches the log — does
/// not need one.
fn apply_root(
    cmd: &str,
    root_plan: &Plan,
    privileged_rules: &BTreeSet<String>,
    session: &str,
    elevator: &dyn Elevator,
    oplog: Option<&mut Oplog>,
) -> io::Result<FunnelReport> {
    let request = privilege::request_from(
        root_plan,
        |rule| privileged_rules.contains(rule),
        cmd,
        session,
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no privileged items"))?;
    let reply = elevator.run(&request)?;
    log_reply(oplog, cmd, &reply);
    Ok(FunnelReport::of_reply(&reply))
}

/// Prints the report and returns the exit code the command settled on.
fn finish(json: bool, verbose: u8, report: &PipelineReport, code: u8) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("sweep {}: cannot serialise report: {error}", report.command);
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", render(report, verbose));
    }
    ExitCode::from(code)
}

use crate::consent::Consent;

/// What the user said about using root for the root-owned part of the plan.
enum Elevation {
    Granted,
    Declined(String),
}

/// Asks for elevation, and declines when there is nobody to ask.
///
/// This is a second question on purpose: `--yes` answers "delete this plan", not
/// "become root". A script that wants the system half says `--privileged`, and a
/// run whose stdin is not a terminal declines rather than reaching for sudo on
/// its own.
fn elevate_consent(command: &str, items: usize, bytes: u64, allowed: bool) -> Elevation {
    if allowed {
        return Elevation::Granted;
    }
    if !io::stdin().is_terminal() {
        // The count is added by the caller, which is the only place that knows
        // both halves; repeating it here produced a sentence that said the same
        // thing twice.
        return Elevation::Declined(
            "stdin is not a terminal, so nobody could be asked; re-run with --privileged to \
             sweep the system section (nothing outside $HOME was touched)"
                .to_string(),
        );
    }

    eprint!(
        "sweep {command}: {items} of these items ({}) are root-owned.\n\
         Elevate with run0/sudo to remove them? [y/N] ",
        human_bytes(bytes)
    );
    let _ = io::stderr().flush();

    let mut answer = String::new();
    match io::stdin().read_line(&mut answer) {
        Ok(0) => {
            Elevation::Declined("no answer on stdin; the system section was left alone".into())
        }
        Ok(_) => {
            let answer = answer.trim().to_ascii_lowercase();
            if answer == "y" || answer == "yes" {
                Elevation::Granted
            } else {
                Elevation::Declined(
                    "the system section was left alone; run with --privileged to include it"
                        .to_string(),
                )
            }
        }
        Err(error) => Elevation::Declined(format!(
            "cannot read the confirmation ({error}); the system section was left alone"
        )),
    }
}

/// Writes one `SKIPPED` row per item that was never attempted.
pub(super) fn skip_unattempted(oplog: Option<&mut Oplog>, cmd: &str, plan: &Plan, code: &str) {
    let Some(log) = oplog else {
        return;
    };
    let ts = rfc3339(now_unix());
    let session = log.session().to_string();
    for item in plan.items() {
        let (path, path_hex) = encode_path(item.literal());
        log.append(Record {
            ts: ts.clone(),
            cmd,
            session: &session,
            action: Action::Skipped,
            rule: item.rule().as_str(),
            path,
            path_hex,
            bytes: 0,
            reason: Some(code),
            detail: Some(
                "root-owned and not elevated; nothing was attempted as the user".to_string(),
            ),
        });
    }
}

/// Appends the elevated child's report to the user's log.
///
/// The child never writes the log itself: root opening a file inside the user's
/// state directory is a worse arrangement than trusting this binary's own output
/// on a pipe, which is what it is.
pub(super) fn log_reply(oplog: Option<&mut Oplog>, cmd: &str, reply: &privilege::Reply) {
    let Some(log) = oplog else {
        return;
    };
    let ts = rfc3339(now_unix());
    let session = log.session().to_string();
    for result in &reply.results {
        let (path, path_hex) = match privilege::decode_path(&result.path_hex) {
            Some(exact) => encode_path(&exact),
            // A reply we cannot decode is not silently mis-filed: the display
            // path and the hex both come from the same child, so this only
            // happens if the child is not this binary.
            None => (result.path.clone(), Some(result.path_hex.clone())),
        };
        log.append(Record {
            ts: ts.clone(),
            cmd,
            session: &session,
            action: result.action,
            rule: &result.rule,
            path,
            path_hex,
            bytes: result.bytes,
            reason: result.code.as_deref(),
            detail: result.detail.clone(),
        });
    }
}

fn matches_expected_plan(command: &str, plan: &Plan, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    if expected == plan.hash() {
        return true;
    }
    eprintln!(
        "sweep {command}: plan hash mismatch (expected {expected:?}, found {}).\nNothing was changed. Run with --dry-run to review the current plan.",
        plan.hash()
    );
    false
}

fn confirm(command: &str, plan: &Plan, report: &PipelineReport, yes: bool) -> Consent {
    use std::fmt::Write as _;

    if yes {
        return Consent::Granted;
    }

    let count = plan.len();
    let size = human_bytes(plan.total_bytes());
    let sections = report
        .sections
        .iter()
        .filter(|section| section.items > 0)
        .map(|section| section.section)
        .collect::<Vec<_>>()
        .join(", ");
    let mut prompt = format!(
        "sweep {command} will permanently remove {count} items ({size}).\n\
         Sections with candidates: {sections}\nPlan hash: {}\nExample paths:\n",
        plan.hash()
    );
    for item in plan.items().iter().take(5) {
        let _ = writeln!(prompt, "  {:?}", item.literal());
    }
    if count > 5 {
        let _ = writeln!(prompt, "  … and {} more", count - 5);
    }
    prompt.push_str("Continue?");
    crate::consent::ask(&prompt, &format!("remove {count} items ({size})"), false)
}

pub(super) struct Built {
    pub(super) plan: Plan,
    pub(super) report: PipelineReport,
}

pub(super) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
