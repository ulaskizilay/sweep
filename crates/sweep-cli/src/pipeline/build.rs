use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::progress::Progress;
use sweep_core::fs_facts::MountTable;
use sweep_core::probe::RealProbe;
use sweep_core::rules::{Kind, Privilege, Rule, RuleSet, Section};
use sweep_core::scan::Limits;
use sweep_core::validate::{AllowedRoot, Policy, ValidateCtx};
use sweep_core::{Mode, Plan, Xdg};

use super::execute::execute;
use super::{
    now_unix, privileged_rule_ids, Built, FunnelReport, PipelineReport, Refusal, RuleRun, Scope,
    SectionRun, Sections, Status, Totals,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn build(
    scope: Scope,
    set: &RuleSet,
    xdg: &Xdg,
    probe: &RealProbe,
    mounts: &MountTable,
    only: &[Section],
    limits: &Limits,
    mode: Mode,
    ignore: &sweep_core::ignore::Ignore,
    progress: Option<&Progress>,
) -> Built {
    let command = scope.command;
    let sections = scope.sections(only);
    // The report lists every rule the user asked to see; `sections` decides
    // which of them may run. Those differ for a bare `clean`, which lists the
    // sections another command owns (status `belongs to another command`)
    // instead of hiding them, but scans none of them. A command that owns its
    // section reports only that section, because seventeen rows of "not
    // selected" is not a preview.
    let report_sections: Vec<Section> = match (only.is_empty(), scope.sections) {
        (false, _) => only.to_vec(),
        (true, Sections::Assigned(section)) => vec![section],
        (true, Sections::Clean) => Section::ALL.to_vec(),
    };
    let selected = set.select(&report_sections, xdg);
    let now = now_unix();

    // Every deletable root becomes an allowed root, because validation works on
    // "is this path inside something a rule declared?" and one plan mixes items
    // from several rules. Overlapping roots are fine: the deepest rule is the
    // one that records the item, thanks to the selection order.
    let deleting: Vec<&Rule> = selected
        .iter()
        .copied()
        .filter(|rule| rule.enabled && rule.kind.deletes())
        .collect();
    // A glob root becomes as many concrete directories as it matches. An
    // expansion error means "unknown", so that rule contributes no allowed root
    // and is reported as an incomplete scan below instead of being planned.
    let allowed: Vec<AllowedRoot> = deleting
        .iter()
        .flat_map(|rule| {
            rule.expanded_roots(xdg)
                .unwrap_or_default()
                .into_iter()
                .map(|path| {
                    let mut root = AllowedRoot::new(path).pinned_to_current_device(mounts);
                    // A tool cache owns its directory: the sweep removes the root too.
                    root.allow_root_itself = rule.kind == Kind::ToolCache;
                    // A system rule only ever removes files owned by root, whoever is
                    // asking. The elevated child re-applies the same expectation.
                    if rule.privilege == Privilege::Root {
                        root = root.owned_by_root();
                    }
                    root
                })
        })
        .collect();
    let roots: Vec<PathBuf> = deleting
        .iter()
        .flat_map(|rule| rule.expanded_roots(xdg).unwrap_or_default())
        .collect();
    // The claim set is the whole catalog, not this run's selection. A root
    // another rule names is off limits to the blanket sweep whatever the user
    // asked for, and whether that rule is enabled, disabled or report-only: the
    // catalog saying "I look at this path" is the reason, and none of those
    // three answers makes the blanket sweep a better owner. Taking the claim
    // set from `deleting` made it depend on `--only`: a bare `clean` left
    // `{cache}/lutris` alone because `app.lutris.cache` claimed a child of it,
    // while `clean --only user-essentials` planned the parent and would have
    // removed the GOG and Epic tokens stored at its root.
    //
    // A glob root claims every directory it currently matches. Those are the
    // concrete targets the rule would take, so the blanket sweep must leave
    // each one alone for the same reason it leaves a literal root alone.
    let claims: Vec<PathBuf> = set
        .rules()
        .iter()
        .flat_map(|rule| rule.expanded_roots(xdg).unwrap_or_default())
        .collect();

    let ctx = ValidateCtx {
        xdg,
        probe,
        allowed: &allowed,
        // The pipeline deletes what it plans, so the policy is the strict one.
        // Dry run is a *mode of the funnel*, not a weaker policy: the preview
        // must exercise exactly the checks the real run will.
        //
        // One exception, and it is narrower than it looks: a run that may touch
        // `project-artifacts` may unlink a symbolic link. `node_modules/.bin`
        // and a virtualenv's `bin/python3` are links the package manager wrote,
        // and a sweep that leaves them behind leaves a tree that still looks
        // installed. The flag alone cannot put a link in a plan - only the
        // artifact walk emits one - and the sink unlinks the link, never its
        // target. A `versions` entry sets the same flag for its own walk, per
        // rule, because a release tree holds its own links; every other command
        // keeps the refusal.
        policy: Policy {
            allow_leaf_symlink: sections.contains(&Section::ProjectArtifacts),
            ..Policy::default()
        },
    };

    let mut plan = Plan::new();
    if !ignore.is_empty() {
        plan.set_ignore(ignore.clone());
    }
    let mut runs: Vec<RuleRun> = Vec::with_capacity(selected.len());
    let mut notes: Vec<String> = Vec::new();

    for (index, rule) in selected.iter().enumerate() {
        if let Some(status) = skip_reason(rule, xdg, &sections) {
            runs.push(base_run(
                rule,
                status,
                skip_detail(command, rule, xdg, status),
            ));
            continue;
        }
        if let Some(progress) = progress {
            progress.step(format!("{} ({}/{})", rule.id, index + 1, selected.len()));
        }
        let roots = match rule.expanded_roots(xdg) {
            Ok(roots) => roots,
            Err(error) => {
                // A pattern that cannot be resolved completely is an unknown,
                // and unknown never deletes. The detail names the pattern
                // rather than pretending the target is absent.
                runs.push(base_run(
                    rule,
                    Status::ScanIncomplete,
                    Some(error.to_string()),
                ));
                continue;
            }
        };
        if roots.is_empty() {
            runs.push(base_run(rule, Status::NotPresent, None));
            continue;
        }
        let per_root: Vec<RuleRun> = roots
            .iter()
            .map(|root| execute(rule, root, probe, &ctx, limits, &mut plan, &claims, now))
            .collect();
        runs.push(merge_roots(rule, per_root));
    }

    plan.finish();

    let declared_off = runs
        .iter()
        .filter(|run| run.status == Status::DeclaredDisabled)
        .count();
    if declared_off > 0 {
        notes.push(format!(
            "{declared_off} rules are declared disabled by the catalog and are listed but \
             never planned"
        ));
    }
    let absent = runs
        .iter()
        .filter(|run| run.status == Status::NotPresent)
        .count();
    if absent > 0 {
        notes.push(format!(
            "{absent} rule roots are not present on this machine and were skipped"
        ));
    }
    let opt_in: Vec<&str> = Section::ALL
        .into_iter()
        .filter(|section| section.is_opt_in())
        .filter(|section| {
            runs.iter()
                .any(|run| run.status == Status::OptIn && run.section == section.as_str())
        })
        .map(|section| section.as_str())
        .collect();
    if !opt_in.is_empty() {
        // Nothing in these sections is scanned, so the note must not imply a
        // size: the number only exists once the user asks for that section.
        notes.push(format!(
            "{} {} opt-in and was not scanned; `sweep {command} --only {}` reviews it",
            opt_in.join(", "),
            if opt_in.len() == 1 { "is" } else { "are" },
            opt_in.join(" --only ")
        ));
    }
    // A report-only row says what stays and why, which is the honest answer but
    // a dead end: the helper that wrote an AUR cache has its own command for the
    // rest of it. Naming that command is the difference between "20 GiB you
    // cannot have automatically" and "20 GiB you cannot have automatically, and
    // here is the one that can". Only the helpers whose flag was read out of the
    // installed man page are named; a command sweep has not checked would be a
    // guess dressed as advice.
    let mut cache_cleaners: Vec<&str> = Vec::new();
    for run in &runs {
        if run.section != Section::Aur.as_str() || run.status != Status::ReportOnly {
            continue;
        }
        // Ids follow `<section>.<helper>.<what>`; a user pack rule that names a
        // helper sweep does not know gets no claim from here.
        let mut parts = run.id.split('.');
        if parts.next() != Some("aur") {
            continue;
        }
        let Some(helper) = parts.next() else {
            continue;
        };
        if let Some((_, command)) = AUR_CACHE_CLEAN.iter().find(|(name, _)| *name == helper) {
            if !cache_cleaners.contains(command) {
                cache_cleaners.push(command);
            }
        }
    }
    if !cache_cleaners.is_empty() {
        let names = cache_cleaners.join(" and ");
        notes.push(if cache_cleaners.len() == 1 {
            format!(
                "{names} also cleans the cached sources and untracked files in that cache and \
                 keeps VCS sources; sweep leaves them because a user-edited PKGBUILD exists \
                 only there"
            )
        } else {
            format!(
                "{names} also clean the cached sources and untracked files in those caches and \
                 keep VCS sources; sweep leaves them because a user-edited PKGBUILD exists \
                 only there"
            )
        });
    }

    let incomplete: Vec<&str> = runs
        .iter()
        .filter(|run| run.status == Status::ScanIncomplete)
        .map(|run| run.id.as_str())
        .collect();
    if !incomplete.is_empty() {
        notes.push(format!(
            "{} rules were skipped because their scan did not complete; nothing from a \
             partial scan is planned: {}",
            incomplete.len(),
            incomplete.join(", ")
        ));
    }
    let root_ids = privileged_rule_ids(set);
    let unreadable: Vec<&str> = runs
        .iter()
        .filter(|run| run.status == Status::Unreadable && root_ids.contains(&run.id))
        .map(|run| run.id.as_str())
        .collect();
    if !unreadable.is_empty() {
        // This is not a broken path; it is a root cache the user cannot see.
        // Saying so once is the difference between "sweep found nothing" and
        // "sweep could not look".
        notes.push(format!(
            "{} {} could not be read as your user and {} not planned: {}. A plan you cannot \
             see is not one you can confirm",
            unreadable.len(),
            if unreadable.len() == 1 {
                "root cache"
            } else {
                "root caches"
            },
            if unreadable.len() == 1 { "was" } else { "were" },
            unreadable.join(", ")
        ));
    }
    for run in &runs {
        if run.preserved.is_empty() {
            continue;
        }
        // "Kept because it could not be read" is the opposite of a skip the user
        // can ignore, so it is stated once in the summary and not only in the
        // per-rule detail.
        let mut names = run.preserved.iter().take(3).cloned().collect::<Vec<_>>();
        if run.preserved.len() > names.len() {
            names.push(format!("and {} more", run.preserved.len() - names.len()));
        }
        notes.push(format!(
            "{} {} preserved because {} snapshots could not be read completely: {}",
            run.preserved.len(),
            if run.preserved.len() == 1 {
                "repository"
            } else {
                "repositories"
            },
            if run.preserved.len() == 1 {
                "its"
            } else {
                "their"
            },
            names.join(", ")
        ));
    }

    let sections = summarise_sections(&runs);
    let totals = Totals {
        rules: runs.len(),
        planned: runs
            .iter()
            .filter(|run| run.status == Status::Planned)
            .count(),
        skipped: runs.iter().filter(|run| run.status.is_skip()).count(),
        items: plan.len(),
        refused: plan.denied().len(),
        bytes: plan.total_bytes(),
    };
    if totals.bytes > 0 && touches_copy_on_write(&roots, mounts) {
        // The number is what the inodes account for, not what `statvfs` will
        // gain back. On btrfs those differ, and a maintenance tool that silently
        // equates them is how "freed 40 GB" gets into a bug report about a full
        // disk.
        notes.push(COPY_ON_WRITE_NOTE.to_string());
    }

    let refusals = summarise_refusals(&plan);
    // Two routes reach the same outcome: a walk blocks an ignored entry before it
    // is ever a candidate, and a kind whose candidates come from somewhere else
    // (a blob store, a package cache) has the plan refuse it. The user cares
    // about one number, so both are summed here.
    let ignored = runs.iter().map(|run| run.ignored).sum::<usize>()
        + refusals
            .iter()
            .filter(|refusal| refusal.code == "ignored")
            .map(|refusal| refusal.count)
            .sum::<usize>();
    if ignored > 0 {
        // The user wrote a line to protect something. Confirming it took effect
        // is the difference between "my ignore file works" and "did I put it in
        // the right place", and only the tool knows which paths it skipped.
        notes.push(format!(
            "{ignored} {} left alone by your ignore file (~/.config/sweep/ignore)",
            if ignored == 1 {
                "path was"
            } else {
                "paths were"
            }
        ));
    }
    Built {
        report: PipelineReport {
            command,
            mode: if mode.is_dry_run() {
                "dry-run"
            } else {
                "apply"
            },
            plan_hash: plan.hash().to_string(),
            sections,
            rules: runs,
            refusals,
            funnel: FunnelReport::default(),
            elevation: None,
            log: None,
            totals,
            notes,
        },
        plan,
    }
}

/// Said once per report when the plan holds bytes on a copy-on-write filesystem.
///
/// A constant because a test has to tell it apart from a note that reports a
/// withdrawal: on btrfs this note is always there, and a test asserting "no
/// notes at all" would pass on ext4 and fail on the filesystem the job exists
/// to cover.
pub(super) const COPY_ON_WRITE_NOTE: &str = "sizes are the sum of st_blocks; on a copy-on-write \
    filesystem, extents shared with a snapshot or a reflink may free less than that";

/// The AUR helpers whose own cache-clean command was verified, with that command.
///
/// `paru -Sc` and `yay -Sc` clean cached AUR packages and the untracked files in
/// the cache, keeping already-downloaded VCS sources. Both sentences were read
/// out of the installed man pages, not remembered. `trizen` is deliberately
/// absent: its flag was not read here, and a command sweep has not checked is
/// worse than no command at all.
const AUR_CACHE_CLEAN: &[(&str, &str)] = &[("paru", "paru -Sc"), ("yay", "yay -Sc")];

pub(super) fn touches_copy_on_write(roots: &[PathBuf], mounts: &MountTable) -> bool {
    roots.iter().any(|root| {
        mounts
            .find(root)
            .map(|mount| mount.fstype.is_cow())
            .unwrap_or(false)
    })
}

/// Why a rule contributed nothing before it was scanned.
pub(super) fn skip_reason(rule: &Rule, xdg: &Xdg, sections: &[Section]) -> Option<Status> {
    if !rule.enabled {
        return Some(Status::DeclaredDisabled);
    }
    // A section another command owns is not missing and not empty; it is out of
    // this command's scope. Saying so is what makes `sweep clean` explain
    // `purge` rather than silently under-report.
    if rule.section.command().is_some() && !sections.contains(&rule.section) {
        return Some(Status::CommandScoped);
    }
    // Model weights are the one target that may not be re-downloadable, so the
    // section is skipped unless the user named it. The rules stay enabled: the
    // section name *is* the consent, and there is no second switch to keep in
    // sync with it.
    if rule.section.is_opt_in() && !sections.contains(&rule.section) {
        return Some(Status::OptIn);
    }
    if rule.missing_requirement(xdg).is_some() {
        return Some(Status::MissingRequirement);
    }
    None
}

fn skip_detail(command: &str, rule: &Rule, xdg: &Xdg, status: Status) -> Option<String> {
    match status {
        Status::MissingRequirement => rule
            .missing_requirement(xdg)
            .map(|requirement| format!("requires {}", requirement.label())),
        Status::OptIn => Some(format!(
            "run `sweep {command} --only {}` to review it",
            rule.section.as_str()
        )),
        Status::CommandScoped => Some(format!(
            "this section belongs to `sweep {}`",
            rule.section.command().unwrap_or("clean")
        )),
        _ => None,
    }
}

/// Names the one unreadable case a user can act on.
///
/// A root cache with 0700 permissions exists but is invisible to the user
/// process, and planning happens before any password is typed. The alternative
/// would be to let the child choose the items for the plan the user confirms;
/// until that lands, the honest answer is one line saying what could not be
/// looked at.
pub(super) fn unreadable_detail(rule: &Rule) -> Option<String> {
    if rule.privilege != Privilege::Root {
        return None;
    }
    Some(
        "not readable as your user (root-only directory), so it was not planned; \
         a cache you cannot see is not a plan you can confirm"
            .to_string(),
    )
}

pub(super) fn base_run(rule: &Rule, status: Status, detail: Option<String>) -> RuleRun {
    RuleRun {
        id: rule.id.to_string(),
        section: rule.section.as_str(),
        kind: rule.kind.as_str(),
        status,
        items: 0,
        refused: 0,
        bytes: 0,
        scanned_bytes: 0,
        ignored: 0,
        preserved: Vec::new(),
        detail,
    }
}

/// Combines the per-directory runs of one glob root into the single row the
/// report prints.
///
/// A rule that matched three version directories is still one rule, so the
/// counters add up and the status is the strongest answer any directory gave. A
/// directory whose scan did not complete never turns the whole rule into a
/// clean "planned": the detail says how many were skipped, and nothing from
/// those directories is in the plan.
fn merge_roots(rule: &Rule, runs: Vec<RuleRun>) -> RuleRun {
    let total = runs.len();
    let mut merged = base_run(rule, Status::Planned, None);
    let first_status = runs
        .first()
        .map(|run| run.status)
        .unwrap_or(Status::Planned);
    let mut planned = 0;
    let mut report_only = 0;
    let mut incomplete = 0;
    let mut incomplete_reason: Option<String> = None;
    let mut unreadable = 0;
    let mut empty = 0;

    for run in runs {
        merged.items += run.items;
        merged.refused += run.refused;
        merged.bytes = merged.bytes.saturating_add(run.bytes);
        merged.scanned_bytes = merged.scanned_bytes.saturating_add(run.scanned_bytes);
        merged.ignored += run.ignored;
        merged.preserved.extend(run.preserved);
        match run.status {
            Status::Planned => planned += 1,
            Status::ReportOnly => report_only += 1,
            Status::ScanIncomplete => {
                incomplete += 1;
                // The per-root run already knows which budget ran out. Merging
                // the roots must not replace that with a count: "could not be
                // scanned completely" leaves the user with no next action,
                // while "entry budget exhausted" at least names the cause.
                if incomplete_reason.is_none() {
                    incomplete_reason = run.detail.clone();
                }
            }
            Status::Unreadable => unreadable += 1,
            Status::Empty => empty += 1,
            _ => {}
        }
        if merged.detail.is_none() {
            merged.detail = run.detail;
        }
    }

    merged.status = if planned > 0 {
        Status::Planned
    } else if report_only > 0 {
        Status::ReportOnly
    } else if incomplete > 0 {
        Status::ScanIncomplete
    } else if unreadable > 0 {
        Status::Unreadable
    } else if empty > 0 {
        Status::Empty
    } else {
        first_status
    };
    if incomplete > 0 {
        let reason = incomplete_reason
            .map(|reason| format!(" ({reason})"))
            .unwrap_or_default();
        merged.detail = Some(format!(
            "{incomplete} of {total} matched directories could not be scanned completely{reason}; \
             nothing from those directories is planned"
        ));
    }
    merged
}

fn summarise_refusals(plan: &Plan) -> Vec<Refusal> {
    let mut counts: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
    for denied in plan.denied() {
        *counts
            .entry((denied.rule.to_string(), denied.reason.code()))
            .or_insert(0) += 1;
    }
    let mut refusals: Vec<Refusal> = counts
        .into_iter()
        .map(|((rule, code), count)| Refusal { rule, code, count })
        .collect();
    refusals.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.rule.cmp(&right.rule))
            .then_with(|| left.code.cmp(right.code))
    });
    refusals
}

pub(super) fn summarise_sections(runs: &[RuleRun]) -> Vec<SectionRun> {
    Section::ALL
        .into_iter()
        .filter_map(|section| {
            let rules: Vec<&RuleRun> = runs
                .iter()
                .filter(|run| run.section == section.as_str())
                .collect();
            if rules.is_empty() {
                return None;
            }
            Some(SectionRun {
                section: section.as_str(),
                rules: rules.len(),
                items: rules.iter().map(|run| run.items).sum(),
                refused: rules.iter().map(|run| run.refused).sum(),
                bytes: rules.iter().map(|run| run.bytes).sum(),
            })
        })
        .collect()
}
