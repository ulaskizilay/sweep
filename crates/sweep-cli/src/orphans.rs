//! `sweep orphans` — list and optionally trash unowned cache directories.
//!
//! `sweep clean` refuses to guess about directories with no catalog rule
//! (`docs/ORPHAN_DATA.md`). This command surfaces those candidates from
//! [`orphan_cache`] with their size and age, and moves chosen or age-gated
//! directories to the freedesktop trash (`renameat2`) only when `--trash` is
//! passed and confirmed.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sweep_core::oplog::{encode_path, rfc3339, session_id, Action as LogAction, Oplog, Record};
use sweep_core::paths::Xdg;
use sweep_core::probe::RealProbe;

use crate::consent::{self, Consent};
use crate::format::{human_bytes, plural};
use crate::orphan_cache::{self, Candidate, Report as OrphanReport};
use crate::trash::Trash;

pub const DEFAULT_MIN_AGE_DAYS: u64 = 30;
const SECS_PER_DAY: i64 = 86_400;

#[derive(Debug, Serialize)]
struct OrphanEntry {
    name: String,
    path: PathBuf,
    bytes: u64,
    age_days: u64,
    eligible: bool,
}

#[derive(Debug, Serialize)]
struct TrashResult {
    name: String,
    path: PathBuf,
    bytes: u64,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Debug, Serialize)]
struct Report {
    version: String,
    generated_at: String,
    complete: bool,
    min_age_days: u64,
    trash: bool,
    dry_run: bool,
    candidates: Vec<OrphanEntry>,
    results: Vec<TrashResult>,
}

pub fn run(
    names: Vec<String>,
    trash: bool,
    dry_run: bool,
    yes: bool,
    min_age: u64,
    json: bool,
) -> ExitCode {
    let xdg = match Xdg::from_env() {
        Ok(xdg) => xdg,
        Err(error) => {
            eprintln!("sweep orphans: {error}");
            return ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT);
        }
    };
    let probe = match RealProbe::new() {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("sweep orphans: {error}");
            return ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT);
        }
    };

    let now = now_unix();
    let (candidates, complete) = match orphan_cache::scan(&xdg, &probe) {
        OrphanReport::Absent => (Vec::new(), true),
        OrphanReport::Unavailable(why) => {
            eprintln!("sweep orphans: {why}");
            return ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT);
        }
        OrphanReport::Found {
            candidates,
            complete,
        } => (candidates, complete),
    };

    let selected = match select_targets(&candidates, &names, min_age, now) {
        Ok(selected) => selected,
        Err(missing) => {
            for name in missing {
                eprintln!("sweep orphans: `{name}` is not an orphan cache candidate");
            }
            return ExitCode::from(crate::EXIT_DECLINED);
        }
    };

    let entries: Vec<OrphanEntry> = candidates
        .iter()
        .map(|candidate| {
            let age = age_days(candidate.newest, now);
            let eligible = if names.is_empty() {
                age >= min_age
            } else {
                names.iter().any(|name| name == &candidate.name)
            };
            OrphanEntry {
                name: candidate.name.clone(),
                path: candidate.path.clone(),
                bytes: candidate.bytes,
                age_days: age,
                eligible,
            }
        })
        .collect();

    let mut report = Report {
        version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: rfc3339(now),
        complete,
        min_age_days: min_age,
        trash,
        dry_run,
        candidates: entries,
        results: Vec::new(),
    };

    if !trash || dry_run {
        return finish_preview(&report, &selected, trash, dry_run, json);
    }

    if selected.is_empty() {
        if json {
            return emit_json(&report, ExitCode::SUCCESS);
        }
        println!(
            "  no orphan cache directories meet the {min_age}-day threshold; nothing was moved."
        );
        return ExitCode::SUCCESS;
    }

    let total_bytes: u64 = selected.iter().map(|candidate| candidate.bytes).sum();
    if !json {
        print_candidates(&report, &selected);
    }
    let prompt = format!(
        "Move {} ({}) to the trash?",
        plural(selected.len(), "orphan cache directory"),
        human_bytes(total_bytes)
    );
    let what = format!("move {} to the trash", plural(selected.len(), "directory"));
    if let Consent::Declined(reason) = consent::ask(&prompt, &what, yes) {
        if !json {
            eprintln!("sweep orphans: {reason}");
        } else {
            return emit_json(&report, ExitCode::from(crate::EXIT_DECLINED));
        }
        return ExitCode::from(crate::EXIT_DECLINED);
    }

    let trash_dir = match Trash::open(&xdg) {
        Ok(trash) => trash,
        Err(error) => {
            eprintln!("sweep orphans: the trash is not available: {error}");
            return ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT);
        }
    };

    report.results = move_to_trash(&xdg, &trash_dir, &selected, now);
    if json {
        return emit_json(&report, ExitCode::SUCCESS);
    }
    for result in &report.results {
        match result.action {
            "trashed" => {
                println!(
                    "  trashed {} ({})",
                    result.path.display(),
                    human_bytes(result.bytes)
                );
            }
            _ => {
                let reason = result.message.as_deref().unwrap_or("skipped");
                eprintln!("  skipped {}: {reason}", result.path.display());
            }
        }
    }
    ExitCode::SUCCESS
}

fn finish_preview(
    report: &Report,
    selected: &[&Candidate],
    trash: bool,
    dry_run: bool,
    json: bool,
) -> ExitCode {
    if json {
        return emit_json(report, ExitCode::SUCCESS);
    }
    if report.candidates.is_empty() {
        if report.complete {
            println!("  no orphan cache directories found.");
        } else {
            println!("  no orphan cache directories found within the scan budget.");
        }
        return ExitCode::SUCCESS;
    }

    print_candidates(report, selected);
    if trash && dry_run {
        println!(
            "  dry run: {} would move to the trash; nothing was moved.",
            plural(selected.len(), "directory")
        );
    } else if !selected.is_empty() {
        println!(
            "  run `sweep orphans --trash` to move {} ({}-day threshold) to the trash.",
            plural(selected.len(), "eligible directory"),
            report.min_age_days
        );
    }
    ExitCode::SUCCESS
}

fn print_candidates(report: &Report, selected: &[&Candidate]) {
    let selected_names: BTreeSet<&str> = selected.iter().map(|c| c.name.as_str()).collect();
    for entry in &report.candidates {
        let marker = if selected_names.contains(entry.name.as_str()) {
            "*"
        } else {
            " "
        };
        println!(
            "  {marker} {:<28} {:>10}  {:>4}d  {}",
            entry.name,
            human_bytes(entry.bytes),
            entry.age_days,
            entry.path.display()
        );
    }
    if !report.complete {
        println!("  note: scan budget reached; results are a lower bound.");
    }
}

fn select_targets<'a>(
    candidates: &'a [Candidate],
    names: &[String],
    min_age: u64,
    now: i64,
) -> Result<Vec<&'a Candidate>, Vec<String>> {
    if names.is_empty() {
        let chosen = candidates
            .iter()
            .filter(|candidate| age_days(candidate.newest, now) >= min_age)
            .collect();
        return Ok(chosen);
    }

    let mut missing = Vec::new();
    let mut chosen = Vec::new();
    for name in names {
        if let Some(candidate) = candidates.iter().find(|c| &c.name == name) {
            if !chosen.iter().any(|c: &&Candidate| c.name == candidate.name) {
                chosen.push(candidate);
            }
        } else {
            missing.push(name.clone());
        }
    }
    if missing.is_empty() {
        Ok(chosen)
    } else {
        Err(missing)
    }
}

fn move_to_trash(xdg: &Xdg, trash: &Trash, selected: &[&Candidate], now: i64) -> Vec<TrashResult> {
    let session = session_id("orphans");
    let mut log = Oplog::open(&xdg.state_dir(), session.clone()).ok();
    let mut results = Vec::with_capacity(selected.len());

    for candidate in selected {
        match trash.send(&candidate.path, xdg) {
            Ok(moved) => {
                if let Some(log) = log.as_mut() {
                    let (path, path_hex) = encode_path(&candidate.path);
                    log.append(Record {
                        ts: rfc3339(now),
                        cmd: "orphans",
                        session: &session,
                        action: LogAction::Trashed,
                        rule: "orphans.cache",
                        path,
                        path_hex,
                        bytes: candidate.bytes,
                        reason: None,
                        detail: Some(format!("moved to {}", moved.to.display())),
                    });
                }
                results.push(TrashResult {
                    name: candidate.name.clone(),
                    path: candidate.path.clone(),
                    bytes: candidate.bytes,
                    action: "trashed",
                    to: Some(moved.to),
                    message: None,
                });
            }
            Err(refusal) => {
                results.push(TrashResult {
                    name: candidate.name.clone(),
                    path: candidate.path.clone(),
                    bytes: candidate.bytes,
                    action: "skipped",
                    to: None,
                    message: Some(refusal.to_string()),
                });
            }
        }
    }
    results
}

fn emit_json(report: &Report, code: ExitCode) -> ExitCode {
    match serde_json::to_string_pretty(report) {
        Ok(body) => {
            println!("{body}");
            code
        }
        Err(error) => {
            eprintln!("sweep orphans: failed to format JSON: {error}");
            ExitCode::from(crate::EXIT_UNSUPPORTED_ENVIRONMENT)
        }
    }
}

fn age_days(newest: i64, now: i64) -> u64 {
    if newest <= 0 || now <= newest {
        return 0;
    }
    ((now - newest) / SECS_PER_DAY) as u64
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(name: &str, age_in_days: i64, now: i64) -> Candidate {
        Candidate {
            name: name.to_string(),
            path: PathBuf::from(format!("/home/u/.cache/{name}")),
            bytes: 2 * 1024 * 1024,
            newest: now - age_in_days * SECS_PER_DAY,
        }
    }

    #[test]
    fn age_days_handles_future_and_zero_timestamps() {
        let now = 1_700_000_000;
        assert_eq!(age_days(0, now), 0);
        assert_eq!(age_days(now + 500, now), 0);
        assert_eq!(age_days(now - 30 * SECS_PER_DAY, now), 30);
    }

    #[test]
    fn select_targets_applies_min_age_when_names_are_empty() {
        let now = 1_700_000_000;
        let candidates = vec![sample("old-app", 45, now), sample("fresh-app", 5, now)];
        let selected = select_targets(&candidates, &[], 30, now).expect("select");
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].name, "old-app");
    }

    #[test]
    fn select_targets_rejects_unknown_explicit_name() {
        let now = 2_000_000;
        let candidates = vec![sample("old-app", 45, now)];
        let err =
            select_targets(&candidates, &["nope".to_string()], 30, now).expect_err("unknown name");
        assert_eq!(err, vec!["nope".to_string()]);
    }
}
