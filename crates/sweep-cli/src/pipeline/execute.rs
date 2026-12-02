use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::format::human_bytes;
use sweep_core::model_cache::{self, Leftover};
use sweep_core::paths::{first_component, is_within};
use sweep_core::pkg_cache;
use sweep_core::probe::RealProbe;
use sweep_core::project;
use sweep_core::rules::{Kind, Rule};
use sweep_core::scan::{self, BlockKind, Collect, Entry, Limits, Select, Spec, Stop};
use sweep_core::trash;
use sweep_core::validate::{Policy, ValidateCtx};
use sweep_core::versions;
use sweep_core::Plan;

use super::build::{base_run, unreadable_detail};
use super::{RuleRun, Status};

#[allow(clippy::too_many_arguments)]
pub(super) fn execute(
    rule: &Rule,
    root: &Path,
    probe: &RealProbe,
    ctx: &ValidateCtx<'_>,
    limits: &Limits,
    plan: &mut Plan,
    all_roots: &[PathBuf],
    now: i64,
) -> RuleRun {
    if rule.kind == Kind::HfCache {
        return execute_hf(rule, root, probe, ctx, limits, plan, now);
    }
    if rule.kind == Kind::PkgCache {
        return execute_pkg(rule, root, probe, ctx, limits, plan, now);
    }
    if rule.kind == Kind::Versions {
        return execute_versions(rule, root, probe, ctx, limits, plan, now);
    }
    if rule.kind == Kind::ProjectArtifacts {
        return execute_project(rule, root, probe, ctx, limits, plan, now);
    }
    if rule.kind == Kind::TrashEmpty {
        return execute_trash(rule, root, probe, ctx, limits, plan);
    }

    // Roots the catalog has an opinion about: the residual cache sweep must not
    // take a target that has a retention policy of its own.
    let claimed: Vec<PathBuf> = all_roots
        .iter()
        .filter(|other| other.as_path() != root && is_within(root, other))
        .cloned()
        .collect();

    let mut spec = Spec::new(rule.max_depth, limits);
    spec.exclude = &rule.exclude;
    spec.skip_roots = &claimed;
    spec.ignore = plan.ignore();
    if rule.kind == Kind::FilePattern {
        spec.select = Select::Files(&rule.patterns);
    }

    let collected = scan::collect(root, root, 0, &spec, probe);

    let mut run = base_run(rule, Status::Planned, None);
    run.scanned_bytes = collected.bytes;
    run.ignored = collected.stats.ignored;

    if collected.missing_root {
        run.status = Status::NotPresent;
        return run;
    }
    if collected.not_a_directory {
        run.status = Status::NotADirectory;
        return run;
    }
    if collected.root_unreadable {
        run.status = Status::Unreadable;
        run.detail = unreadable_detail(rule);
        return run;
    }
    if collected.stop != Stop::Complete {
        // Same rule as the scan contracts in the safety kernel: a budget that ran
        // out means "unknown", and unknown never deletes.
        run.status = Status::ScanIncomplete;
        run.detail = Some(match collected.stop {
            Stop::EntryBudget => "entry budget exhausted".to_string(),
            Stop::TimeBudget => "time budget exhausted".to_string(),
            Stop::Complete => unreachable!("checked above"),
        });
        return run;
    }

    if rule.kind == Kind::ReportOnly {
        run.status = Status::ReportOnly;
        // The numbers stay in `detail` rather than `run.items`/`run.bytes`:
        // those columns count what the plan will remove, and a reported entry is
        // never planned. Putting them in the table would make the section totals
        // promise a reclaim that `--dry-run` then refuses to perform.
        run.detail = Some(format!(
            "{} entries, {} measured, never deleted",
            collected.entries.len(),
            human_bytes(collected.bytes)
        ));
        return run;
    }

    let mut candidates: Vec<&Path> = match rule.kind {
        Kind::ReportOnly => unreachable!("handled above"),
        Kind::FilePattern => {
            // The catalog declares a real retention for these rules (`.crate`
            // after 30 days, rotated logs after 7), so it is applied here rather
            // than printed and ignored: a fresh match stays.
            let cutoff = rule.cutoff(now);
            collected
                .entries
                .iter()
                .filter(|entry| !entry.is_dir && entry.mtime < cutoff)
                .map(|entry| entry.path.as_path())
                .collect()
        }
        Kind::DirSweep => sweep_candidates(&collected, root),
        Kind::ToolCache => {
            let mut paths = sweep_candidates(&collected, root);
            // The root itself is scheduled only when the walk left nothing behind
            // that sweep chose not to touch; otherwise it cannot be removed.
            if collected.blocked.is_empty() {
                paths.push(root);
            }
            paths
        }
        Kind::DirAge => age_candidates(rule, &collected, root, now, &mut run),
        Kind::HfCache
        | Kind::PkgCache
        | Kind::Versions
        | Kind::ProjectArtifacts
        | Kind::TrashEmpty => {
            unreachable!("handled before the walk")
        }
    };
    // Children first is the plan's job (`Plan::finish` sorts deepest-first); the
    // walk already emits post-order, so this stays readable even before sorting.
    candidates.sort();

    plan_candidates(plan, ctx, rule, &mut run, candidates);

    if run.items == 0 && run.refused == 0 {
        run.status = Status::Empty;
        if run.detail.is_none() {
            run.detail = blocked_detail(rule, &collected);
        }
    }
    run
}

/// Build artifacts inside project directories.
///
/// The discovery is [`sweep_core::project`]: a manifest names the project, the
/// manifest that produces a directory names the artifact. This function is the
/// second half - for each artifact it walks the tree completely, refuses the
/// whole artifact if the walk saw anything it could not take, and plans every
/// entry plus the artifact directory itself.
///
/// Two decisions are worth stating:
///
/// * **All or nothing per artifact.** `node_modules` with one unreadable
///   directory would be left as a half-installed tree, which is worse than
///   either state. A partial walk therefore plans nothing and the artifact is
///   counted, with its reason, in the detail line.
/// * **Links are included.** `node_modules/.bin` and a virtualenv's
///   `bin/python3` are links the package manager wrote. Leaving them behind is
///   what makes a "purged" directory still look installed. The plan records each
///   one as a link, and the sink unlinks the link, never its target.
fn execute_project(
    rule: &Rule,
    root: &Path,
    probe: &RealProbe,
    ctx: &ValidateCtx<'_>,
    limits: &Limits,
    plan: &mut Plan,
    now: i64,
) -> RuleRun {
    let found = project::discover(root, rule.max_depth, rule.keep_days, now, limits, probe);
    let mut run = base_run(rule, Status::Planned, None);
    run.scanned_bytes = found.bytes_visited;

    if found.missing_root {
        run.status = Status::NotPresent;
        return run;
    }
    if found.root_is_symlink {
        run.status = Status::SymlinkedRoot;
        run.detail = Some(
            "a symlinked project root is not followed; point the rule at the real directory".into(),
        );
        return run;
    }
    if found.not_a_directory {
        run.status = Status::NotADirectory;
        return run;
    }
    if found.root_unreadable {
        run.status = Status::Unreadable;
        run.detail = unreadable_detail(rule);
        return run;
    }
    if found.stop != Stop::Complete {
        run.status = Status::ScanIncomplete;
        run.detail = Some(match found.stop {
            Stop::EntryBudget => "entry budget exhausted".to_string(),
            Stop::TimeBudget => "time budget exhausted".to_string(),
            Stop::Complete => unreachable!("checked above"),
        });
        return run;
    }

    // Artifacts the discovery already left alone are in `found.skipped`; this
    // counts only the ones that passed discovery and then could not be
    // enumerated completely.
    let mut walk_skipped = 0usize;
    let mut ignored_artifacts = 0usize;
    for artifact in &found.artifacts {
        let mut spec = Spec::new(usize::MAX, limits);
        spec.include_links = true;
        spec.ignore = plan.ignore();
        let collected = scan::collect(&artifact.path, &artifact.path, 0, &spec, probe);
        if collected
            .blocked
            .iter()
            .any(|block| block.kind == BlockKind::Ignored)
        {
            // The user protected something inside this artifact. Removing the
            // rest would leave a tree that looks installed but is not, so the
            // whole artifact stays and the reason is reported by name.
            ignored_artifacts += 1;
            continue;
        }
        if collected.stop != Stop::Complete
            || collected.root_unreadable
            || !collected.blocked.is_empty()
        {
            // Unknown is not empty. A tree whose contents could not be
            // enumerated would be left half-removed, so it is left whole.
            walk_skipped += 1;
            continue;
        }
        let mut candidates: Vec<&Path> = collected
            .entries
            .iter()
            .map(|entry| entry.path.as_path())
            .collect();
        candidates.push(&artifact.path);
        plan_candidates(plan, ctx, rule, &mut run, candidates);
    }

    run.ignored = ignored_artifacts;
    run.detail = Some(project_detail(
        &found,
        walk_skipped,
        ignored_artifacts,
        rule,
        root,
    ));

    if run.items == 0 && run.refused == 0 {
        run.status = Status::Empty;
    }
    run
}

/// The one line a user reads about a project sweep.
///
/// It names what was taken, and then - the part that matters when the answer is
/// "why is this still here" - how many artifact-shaped directories were left
/// alone and why, most frequent reason first.
fn project_detail(
    found: &project::Discovery,
    walk_skipped: usize,
    ignored_artifacts: usize,
    rule: &Rule,
    root: &Path,
) -> String {
    let mut names: Vec<String> = found
        .artifacts
        .iter()
        .map(|artifact| {
            artifact
                .path
                .strip_prefix(root)
                .unwrap_or(&artifact.path)
                .display()
                .to_string()
        })
        .collect();
    let planned = names.len();
    names.truncate(3);
    let mut detail = format!(
        "{} projects, {planned} build directories older than {}d",
        found.projects.len(),
        rule.keep_days
    );
    if !names.is_empty() {
        let more = planned - names.len();
        detail.push_str(": ");
        detail.push_str(&names.join(", "));
        if more > 0 {
            detail.push_str(&format!(" and {more} more"));
        }
    }

    // Counts, not names: a machine with forty `node_modules` directories does not
    // need forty lines, it needs to know that forty were left alone and why.
    let mut reasons: Vec<(&str, usize)> = Vec::new();
    let mut record = |reason: &'static str, count: usize| {
        if count == 0 {
            return;
        }
        match reasons.iter_mut().find(|(existing, _)| *existing == reason) {
            Some((_, total)) => *total += count,
            None => reasons.push((reason, count)),
        }
    };
    for entry in &found.skipped {
        record(entry.reason, 1);
    }
    record(
        "part of the tree could not be read, so the whole artifact was left",
        walk_skipped,
    );
    record(
        "a path your ignore file protects is inside it, so the whole artifact was left",
        ignored_artifacts,
    );
    if reasons.is_empty() {
        return detail;
    }
    reasons.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    let total: usize = reasons.iter().map(|(_, count)| count).sum();
    let mut lines: Vec<String> = reasons
        .iter()
        .take(3)
        .map(|(reason, count)| format!("{reason} ({count})"))
        .collect();
    let shown: usize = reasons.iter().take(3).map(|(_, count)| count).sum();
    if total > shown {
        lines.push(format!("and {} more", total - shown));
    }
    detail.push_str(&format!("; {total} left alone: {}", lines.join(", ")));
    detail
}

/// The Hugging Face hub: the one kind whose candidates come from its own reader.
///
/// The generic walker refuses to follow symlinks, and every file in a hub
/// snapshot *is* a symlink into `blobs/`. Walking it normally would either
/// delete the blobs and leave the snapshots dangling, or plan nothing. So the
/// scan moves to [`sweep_core::model_cache`], and this function only maps its
/// verdicts onto the same statuses and the same plan funnel as every other rule.
fn execute_hf(
    rule: &Rule,
    root: &Path,
    probe: &RealProbe,
    ctx: &ValidateCtx<'_>,
    limits: &Limits,
    plan: &mut Plan,
    now: i64,
) -> RuleRun {
    let found = model_cache::scan(root, rule.keep_days, now, limits, probe);
    let mut run = base_run(rule, Status::Planned, None);
    run.scanned_bytes = found.bytes_visited;

    if found.missing_root {
        run.status = Status::NotPresent;
        return run;
    }
    if found.root_is_symlink {
        run.status = Status::SymlinkedRoot;
        run.detail =
            Some("a symlinked hub is not followed; point the rule at the real path".into());
        return run;
    }
    if found.not_a_directory {
        run.status = Status::NotADirectory;
        return run;
    }
    if found.root_unreadable {
        run.status = Status::Unreadable;
        run.detail = unreadable_detail(rule);
        return run;
    }
    if found.stop != Stop::Complete {
        run.status = Status::ScanIncomplete;
        run.detail = Some(match found.stop {
            Stop::EntryBudget => "entry budget exhausted".to_string(),
            Stop::TimeBudget => "time budget exhausted".to_string(),
            Stop::Complete => unreachable!("checked above"),
        });
        return run;
    }

    let orphans = found.candidates_of(Leftover::UnreferencedBlob);
    let incomplete = found.candidates_of(Leftover::Incomplete);
    let mut detail = format!(
        "{} repositories, {} blobs still linked, {orphans} orphaned blobs, {incomplete} \
         abandoned downloads",
        found.repos, found.referenced
    );
    if !found.preserved.is_empty() {
        let mut names = found.preserved.iter().take(3).cloned().collect::<Vec<_>>();
        if found.preserved.len() > names.len() {
            names.push(format!("and {} more", found.preserved.len() - names.len()));
        }
        detail.push_str(&format!(
            "; {} repositories preserved because their snapshots could not be read: {}",
            found.preserved.len(),
            names.join(", ")
        ));
        // Preserved-whole is a refusal to act, so it belongs in the summary a
        // user reads without `--verbose`, not only in the per-rule detail.
        run.preserved = found.preserved.clone();
    }
    run.detail = Some(detail);

    let candidates: Vec<PathBuf> = found
        .candidates
        .into_iter()
        .map(|candidate| candidate.path)
        .collect();
    plan_candidates(plan, ctx, rule, &mut run, candidates);

    if run.items == 0 && run.refused == 0 {
        run.status = Status::Empty;
    }
    run
}

/// The package cache: retention is a version count, not an age.
///
/// `paccache`'s rule is "keep the newest N versions of each package", and that
/// is the only retention that survives a machine which has not been upgraded in
/// months: an age cutoff would delete the running kernel's package on exactly
/// the system where a rollback matters. The ordering is pacman's own `vercmp`,
/// ported in [`sweep_core::version`], so `1.10` outranks `1.9` and `1.0` outranks
/// `1.0rc1`.
///
/// Selective deletion inside this root is why the child re-derives the selection
/// (`sweep_core::selection`): the elevated process must reach the same verdict
/// per path, not trust the list the parent sent.
fn execute_trash(
    rule: &Rule,
    root: &Path,
    probe: &RealProbe,
    ctx: &ValidateCtx<'_>,
    limits: &Limits,
    plan: &mut Plan,
) -> RuleRun {
    let found = trash::scan(root, limits, probe, plan.ignore());
    let mut run = base_run(rule, Status::Planned, None);

    if found.missing_root {
        run.status = Status::NotPresent;
        return run;
    }
    if found.not_a_directory {
        run.status = Status::NotADirectory;
        run.detail = Some(
            "the trash does not hold both files/ and info/, so no entry can be removed as a pair"
                .to_string(),
        );
        return run;
    }
    if found.root_unreadable {
        run.status = Status::Unreadable;
        return run;
    }
    if found.stop != Stop::Complete {
        run.status = Status::ScanIncomplete;
        run.detail = Some(match found.stop {
            Stop::EntryBudget => "entry budget exhausted".to_string(),
            Stop::TimeBudget => "time budget exhausted".to_string(),
            Stop::Complete => unreachable!("checked above"),
        });
        return run;
    }

    run.scanned_bytes = found.entries.iter().map(|entry| entry.bytes).sum();
    for entry in &found.entries {
        // The payload goes in first so its record is planned against a path the
        // plan already knows. The funnel still decides at apply time: a record
        // whose payload survived is refused, not removed.
        for path in &entry.paths {
            match plan.push(path, &rule.id, ctx) {
                Ok(_) => run.items += 1,
                Err(_) => run.refused += 1,
            }
        }
        plan.pair(&entry.record, &entry.payload);
        match plan.push(&entry.record, &rule.id, ctx) {
            Ok(_) => run.items += 1,
            Err(_) => run.refused += 1,
        }
    }

    if found.skipped > 0 {
        run.detail = Some(format!(
            "{} entries left alone: a payload without a restore record, a tree that could not be \
             read completely, or a path your ignore file protects",
            found.skipped
        ));
    }

    run.bytes = plan
        .items()
        .iter()
        .filter(|item| item.rule() == &rule.id)
        .map(|item| item.bytes())
        .sum();
    if run.items == 0 && run.refused == 0 {
        run.status = Status::Empty;
    }
    run
}

fn execute_pkg(
    rule: &Rule,
    root: &Path,
    probe: &RealProbe,
    ctx: &ValidateCtx<'_>,
    limits: &Limits,
    plan: &mut Plan,
    now: i64,
) -> RuleRun {
    // The compiler requires `keep_versions` for this kind. Keeping everything is
    // the safe reading if it were ever absent, so an impossible state cannot
    // turn into a plan.
    let keep_versions = rule.keep_versions.unwrap_or(u32::MAX);
    let found = pkg_cache::scan(root, keep_versions, rule.keep_days, now, limits, probe);
    let mut run = base_run(rule, Status::Planned, None);
    run.scanned_bytes = found.bytes_visited;

    if found.missing_root {
        run.status = Status::NotPresent;
        return run;
    }
    if found.root_is_symlink {
        run.status = Status::SymlinkedRoot;
        run.detail = Some(
            "a symlinked package cache is not followed; point the rule at the real path".into(),
        );
        return run;
    }
    if found.not_a_directory {
        run.status = Status::NotADirectory;
        return run;
    }
    if found.root_unreadable {
        run.status = Status::Unreadable;
        run.detail = unreadable_detail(rule);
        return run;
    }
    if found.stop != Stop::Complete {
        run.status = Status::ScanIncomplete;
        run.detail = Some(match found.stop {
            Stop::EntryBudget => "entry budget exhausted".to_string(),
            Stop::TimeBudget => "time budget exhausted".to_string(),
            Stop::Complete => unreachable!("checked above"),
        });
        return run;
    }

    let archives = found
        .candidates
        .iter()
        .filter(|candidate| candidate.kind == pkg_cache::Kind::Archive)
        .count();
    let signatures = found.candidates.len() - archives;
    run.detail = Some(format!(
        "{} packages, {} versions within the keep count of {keep_versions}, \
         {archives} old packages and {signatures} orphaned signatures to remove",
        found.packages, found.kept
    ));
    if found.unrecognised > 0 {
        if let Some(detail) = run.detail.as_mut() {
            detail.push_str(&format!(
                "; {} files that are not packages left alone",
                found.unrecognised
            ));
        }
    }

    let candidates: Vec<PathBuf> = found
        .candidates
        .into_iter()
        .map(|candidate| candidate.path)
        .collect();
    plan_candidates(plan, ctx, rule, &mut run, candidates);

    if run.items == 0 && run.refused == 0 {
        run.status = Status::Empty;
    }
    run
}

/// A directory that holds one entry per installed version of a tool.
///
/// The ranking is [`sweep_core::versions`]: the newest `keep_versions` entries
/// stay, and so does the entry the launcher resolves to. Two properties make the
/// result deletable rather than merely smaller:
///
/// * **The launcher is read first.** If it is missing, not a link, dangling or
///   pointing outside the root, the live entry is unknown and nothing is
///   planned. "Keep the newest" is a guess; the link is the statement.
/// * **A directory entry is taken whole.** The funnel never recurses, so an
///   entry that is a tree is walked completely and planned entry by entry. A
///   walk that could not finish, or that holds a path the ignore file protects,
///   leaves the whole entry in place: half a version is not a version.
fn execute_versions(
    rule: &Rule,
    root: &Path,
    probe: &RealProbe,
    ctx: &ValidateCtx<'_>,
    limits: &Limits,
    plan: &mut Plan,
    now: i64,
) -> RuleRun {
    let keep_versions = rule.keep_versions.unwrap_or(1);
    let Some(keep_link) = rule.keep_link.as_ref().map(|link| link.expand(ctx.xdg)) else {
        // The compiler requires `keep_link` for this kind, so this is the
        // defensive reading of an impossible state: keep everything.
        let mut run = base_run(rule, Status::KeepLinkUnknown, None);
        run.detail = Some("the rule has no keep_link, so the live version is unknown".into());
        return run;
    };

    let found = versions::scan(
        root,
        keep_versions,
        &keep_link,
        rule.keep_days,
        now,
        limits,
        probe,
    );
    let mut run = base_run(rule, Status::Planned, None);
    run.scanned_bytes = found.bytes_visited;

    if found.missing_root {
        run.status = Status::NotPresent;
        return run;
    }
    if found.root_is_symlink {
        run.status = Status::SymlinkedRoot;
        run.detail = Some(
            "a symlinked version directory is not followed; point the rule at the real path".into(),
        );
        return run;
    }
    if found.not_a_directory {
        run.status = Status::NotADirectory;
        return run;
    }
    if found.root_unreadable {
        run.status = Status::Unreadable;
        run.detail = unreadable_detail(rule);
        return run;
    }
    if found.stop != Stop::Complete {
        run.status = Status::ScanIncomplete;
        run.detail = Some(match found.stop {
            Stop::EntryBudget => "entry budget exhausted".to_string(),
            Stop::TimeBudget => "time budget exhausted".to_string(),
            Stop::Complete => unreachable!("checked above"),
        });
        return run;
    }
    if let Some(problem) = found.keep_link_problem {
        run.status = Status::KeepLinkUnknown;
        run.detail = Some(problem.message().to_string());
        return run;
    }

    let mut walk_skipped = 0usize;
    let mut ignored_entries = 0usize;
    let mut withheld = 0usize;
    // A release tree is removed whole, and its installer writes links inside it:
    // the standalone `codex` release is a directory holding `codex` as a link to
    // the real binary. Refusing that link would leave the directory non-empty at
    // the sink, so the user would get "directory not empty" for a removal the
    // plan promised. The flag is per rule, not per run: only this walk emits a
    // link, and the sink unlinks the link without ever following it.
    let tree_ctx = ValidateCtx {
        xdg: ctx.xdg,
        probe: ctx.probe,
        allowed: ctx.allowed,
        policy: Policy {
            allow_leaf_symlink: true,
            ..ctx.policy
        },
    };
    for candidate in &found.candidates {
        if !candidate.is_dir {
            plan_candidates(
                plan,
                &tree_ctx,
                rule,
                &mut run,
                std::iter::once(candidate.path.as_path()),
            );
            continue;
        }

        let mut spec = Spec::new(usize::MAX, limits);
        spec.include_links = true;
        spec.ignore = plan.ignore();
        let collected = scan::collect(&candidate.path, &candidate.path, 0, &spec, probe);
        run.scanned_bytes = run.scanned_bytes.saturating_add(collected.bytes);
        if collected
            .blocked
            .iter()
            .any(|block| block.kind == BlockKind::Ignored)
        {
            // The user protected something inside this version. Removing the
            // rest would leave a tree that looks installed but is not.
            ignored_entries += 1;
            continue;
        }
        if collected.stop != Stop::Complete
            || collected.root_unreadable
            || !collected.blocked.is_empty()
        {
            // Unknown is not empty: a half-removed version is worse than a whole
            // one, because the launcher may still be pointed at it.
            walk_skipped += 1;
            continue;
        }
        let mut paths: Vec<&Path> = collected
            .entries
            .iter()
            .map(|entry| entry.path.as_path())
            .collect();
        paths.push(candidate.path.as_path());
        let refusals_before = plan.denied().len();
        plan_candidates(plan, &tree_ctx, rule, &mut run, paths);
        // The walk finished, but the plan may still have refused a child: a file
        // that is open right now, or one that fails validation. Removing the
        // rest would leave a tree that looks installed but is not - the same
        // outcome the walk checks above exist to avoid - so the whole entry goes
        // back. The refusal stays in the report; what changes is that the entry
        // is no longer half-removed.
        if plan.denied()[refusals_before..]
            .iter()
            .any(|denied| is_within(&candidate.path, &denied.path))
        {
            let withdrawn: Vec<(PathBuf, u64)> = plan
                .items()
                .iter()
                .filter(|item| {
                    item.rule() == &rule.id && is_within(&candidate.path, item.literal())
                })
                .map(|item| (item.path().to_path_buf(), item.bytes()))
                .collect();
            for (path, _) in &withdrawn {
                plan.forget(path);
            }
            run.items = run.items.saturating_sub(withdrawn.len());
            run.bytes = run
                .bytes
                .saturating_sub(withdrawn.iter().map(|(_, bytes)| bytes).sum::<u64>());
            withheld += 1;
        }
    }

    run.ignored = ignored_entries;
    run.detail = Some(versions_detail(
        &found,
        keep_versions,
        walk_skipped,
        ignored_entries,
        withheld,
    ));

    if run.items == 0 && run.refused == 0 {
        run.status = Status::Empty;
    }
    run
}

/// The one line a user reads about a version sweep.
fn versions_detail(
    found: &versions::Scan,
    keep_versions: u32,
    walk_skipped: usize,
    ignored_entries: usize,
    withheld: usize,
) -> String {
    let mut detail = format!(
        "{} entries, keeping the newest {keep_versions} and the launcher target, {} to remove",
        found.entries,
        found
            .candidates
            .len()
            .saturating_sub(walk_skipped + ignored_entries + withheld)
    );
    if found.kept > 0 {
        detail.push_str(&format!("; {} kept", found.kept));
    }
    if found.unrecognised > 0 {
        detail.push_str(&format!(
            "; {} entries left alone because they are not versions or could not be read",
            found.unrecognised
        ));
    }
    if walk_skipped > 0 {
        detail.push_str(&format!(
            "; {walk_skipped} versions left whole because their contents could not be \
             enumerated completely"
        ));
    }
    if ignored_entries > 0 {
        detail.push_str(&format!(
            "; {ignored_entries} versions left whole because a path your ignore file \
             protects is inside them"
        ));
    }
    if withheld > 0 {
        detail.push_str(&format!(
            "; {withheld} versions left whole because a path inside them could not be \
             validated for removal"
        ));
    }
    detail
}

/// Pushes validated candidates into the plan and keeps the per-rule tally.
pub(super) fn plan_candidates<I, P>(
    plan: &mut Plan,
    ctx: &ValidateCtx<'_>,
    rule: &Rule,
    run: &mut RuleRun,
    candidates: I,
) where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    // `Plan::items` is the whole plan, and a glob root runs this function once
    // per matched directory. Summing every item with this rule id would count
    // the earlier directories again on each call, so only the tail added here
    // belongs to this run. The tail is added, not assigned: a rule that plans
    // several artifacts or several version entries calls this once per entry,
    // and the run's total is the sum of all of them.
    let before = plan.items().len();
    for path in candidates {
        match plan.push(path.as_ref(), &rule.id, ctx) {
            Ok(_) => run.items += 1,
            Err(_) => run.refused += 1,
        }
    }

    run.bytes = run.bytes.saturating_add(
        plan.items()[before..]
            .iter()
            .filter(|item| item.rule() == &rule.id)
            .map(|item| item.bytes())
            .sum::<u64>(),
    );
}

/// Everything the walk enumerated, minus a directory that cannot be emptied.
pub(super) fn sweep_candidates<'a>(collected: &'a Collect, root: &'a Path) -> Vec<&'a Path> {
    // One index for the whole rule. Asking `blocked_within` per directory is a
    // comparison per (directory, block) pair, which on a million-entry cache
    // with a thousand blocks was the single largest cost of the preview.
    let blocked = collected.blocked_ancestors();
    collected
        .entries
        .iter()
        .filter(|entry| {
            if !entry.is_dir {
                return true;
            }
            let relative = entry.path.strip_prefix(root).unwrap_or(&entry.path);
            // A directory that still holds an excluded, unreadable, symlinked or
            // claimed entry cannot be removed in one `unlinkat`; planning it would
            // only add a `directory_not_empty` refusal to the report.
            !blocked.contains(relative)
        })
        .map(|entry| entry.path.as_path())
        .collect()
}

/// One entry per top-level subtree with the newest mtime in it.
struct Group<'a> {
    newest: i64,
    entries: Vec<&'a Entry>,
}

/// Top-level subtrees whose every entry is older than the cutoff.
pub(super) fn age_candidates<'a>(
    rule: &Rule,
    collected: &'a Collect,
    root: &'a Path,
    now: i64,
    run: &mut RuleRun,
) -> Vec<&'a Path> {
    let cutoff = rule.cutoff(now);

    let mut groups: BTreeMap<PathBuf, Group<'a>> = BTreeMap::new();
    for entry in &collected.entries {
        let relative = entry.path.strip_prefix(root).unwrap_or(&entry.path);
        let Some(top) = first_component(relative) else {
            continue;
        };
        let group = groups.entry(top).or_insert_with(|| Group {
            newest: i64::MIN,
            entries: Vec::new(),
        });
        group.newest = group.newest.max(entry.mtime);
        group.entries.push(entry);
    }

    let mut candidates = Vec::new();
    let mut recent = 0usize;
    let mut blocked = 0usize;
    let mut blocker = None;
    for (top, group) in &groups {
        // A subtree that contains something we deliberately did not include is
        // not "entirely old": the newest part of it is unknown, and unknown
        // keeps it.
        if let Some(block) = collected.blocked_under(top).first() {
            blocked += 1;
            blocker.get_or_insert(format!(
                "{} holds an entry left alone: {}",
                top.display(),
                block.kind.code()
            ));
            continue;
        }
        if group.newest >= cutoff {
            recent += 1;
            continue;
        }
        candidates.extend(group.entries.iter().map(|entry| entry.path.as_path()));
    }

    if candidates.is_empty() {
        run.status = Status::Empty;
        run.detail = Some(match blocker {
            Some(blocker) => format!(
                "{blocker}; {blocked} subtrees blocked, {recent} newer than {} days",
                rule.keep_days
            ),
            None => format!(
                "{} subtrees, all newer than {} days",
                groups.len(),
                rule.keep_days
            ),
        });
    }
    candidates
}

fn blocked_detail(rule: &Rule, collected: &Collect) -> Option<String> {
    if collected.blocked.is_empty() {
        return None;
    }
    // A `file-pattern` rule plans individual files, so an entry the walker
    // refused to follow only matters when the rule would have selected it: a
    // symlink named `Thumbs.db` is a near miss, but the links the walk passed on
    // the way there are not. Counting those made a `file-pattern` row read as if
    // it had found hundreds of candidates and left them alone.
    let mut counts: BTreeMap<BlockKind, usize> = BTreeMap::new();
    for block in &collected.blocked {
        if rule.kind == Kind::FilePattern
            && !rule
                .patterns
                .iter()
                .any(|pattern| pattern.matches_relative(&block.path))
        {
            continue;
        }
        *counts.entry(block.kind).or_insert(0) += 1;
    }
    if counts.is_empty() {
        return None;
    }
    let parts: Vec<String> = counts
        .into_iter()
        .map(|(kind, count)| format!("{count} {}", kind.code()))
        .collect();
    Some(format!("left alone: {}", parts.join(", ")))
}
