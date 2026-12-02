use crate::format::human_bytes;

use super::{PipelineReport, RuleRun, Status};

pub(super) fn render(report: &PipelineReport, verbose: u8) -> String {
    let mut out = String::new();
    if report.mode == "dry-run" {
        out.push_str(&format!(
            "sweep {} — dry run, nothing is deleted\n\n",
            report.command
        ));
    } else {
        out.push_str(&format!(
            "sweep {} — applying the plan, removals are permanent\n\n",
            report.command
        ));
    }

    out.push_str(&format!(
        "  {:<18} {:>5} {:>7} {:>9} {:>10}\n",
        "section", "rules", "items", "refused", "size"
    ));
    for section in &report.sections {
        out.push_str(&format!(
            "  {:<18} {:>5} {:>7} {:>9} {:>10}\n",
            section.section,
            section.rules,
            section.items,
            section.refused,
            human_bytes(section.bytes)
        ));
    }

    out.push_str(&format!(
        "\n  {:<18} {:>5} {:>7} {:>9} {:>10}\n",
        "total",
        report.totals.rules,
        report.totals.items,
        report.totals.refused,
        human_bytes(report.totals.bytes)
    ));
    out.push_str(&format!("  plan hash         {}\n", report.plan_hash));
    let report_only = report
        .rules
        .iter()
        .filter(|run| run.status == Status::ReportOnly)
        .count();
    out.push_str(&format!(
        "  {} of {} rules planned something, {report_only} reported only, {} were skipped\n",
        report.totals.planned, report.totals.rules, report.totals.skipped
    ));

    // The outcome goes above the reference material. A user who typed `clean`
    // wants to know what happened before they want the list of rules whose tools
    // are not installed on this machine.
    if report.mode != "dry-run" && report.totals.items > 0 {
        out.push_str(&format!(
            "\n  Removed {} of {} planned items, {} accounted.\n",
            report.funnel.removed,
            report.totals.items,
            human_bytes(report.funnel.bytes)
        ));
        if report.funnel.failed > 0 {
            out.push_str(&format!(
                "  {} items failed at the syscall and were left in place; the log has the \
                 reason for each.\n",
                report.funnel.failed
            ));
        }
        if let Some(log) = &report.log {
            out.push_str(&format!(
                "  Logged to {} (session {}).\n",
                log.path, log.session
            ));
        }
    }

    if verbose > 0 {
        out.push_str("\n  per rule\n");
        for rule in &report.rules {
            let detail = rule
                .detail
                .as_deref()
                .map(|detail| format!("  ({detail})"))
                .unwrap_or_default();
            out.push_str(&format!(
                "    {:<34} {:<18} {:>6} {:>9}{detail}\n",
                rule.id,
                rule.status.label(),
                rule.items,
                human_bytes(rule.bytes)
            ));
        }
    }

    let skipped: Vec<&RuleRun> = report
        .rules
        .iter()
        .filter(|run| run.status.is_skip())
        .collect();
    if !skipped.is_empty() {
        out.push_str("\n  skipped\n");
        for rule in skipped {
            let detail = rule
                .detail
                .as_deref()
                .map(|detail| format!(" — {detail}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "    {:<34} {}{detail}\n",
                rule.id,
                rule.status.label()
            ));
        }
    }

    if !report.refusals.is_empty() {
        out.push_str("\n  refused by the safety kernel\n");
        for refusal in report.refusals.iter().take(20) {
            out.push_str(&format!(
                "    {:<34} {:<22} {}\n",
                refusal.rule, refusal.code, refusal.count
            ));
        }
        if report.refusals.len() > 20 {
            out.push_str(&format!(
                "    ... {} more rule/reason pairs\n",
                report.refusals.len() - 20
            ));
        }
    }

    if !report.funnel.skip_codes.is_empty() {
        // The preview runs the same funnel with the removal turned off, so its
        // counts are predictions. "refused at the final sink" would claim an
        // action the dry run did not take.
        out.push_str(if report.mode == "dry-run" {
            "\n  would be refused at the final sink\n"
        } else {
            "\n  refused at the final sink\n"
        });
        for code in &report.funnel.skip_codes {
            out.push_str(&format!("    {:<26} {}\n", code.code, code.count));
        }
    }

    for note in &report.notes {
        out.push_str(&format!("\n  note: {note}\n"));
    }

    if report.totals.items == 0 {
        out.push_str("\n  Nothing to remove. Run `sweep rules list` to see the catalog.\n");
    } else if report.mode == "dry-run" {
        out.push_str(&format!(
            "\n  Preview only: {} items, {} would be removed permanently.\n  \
             Nothing was deleted. Run `sweep {}` to apply this plan.\n",
            report.funnel.would_remove,
            human_bytes(report.funnel.bytes),
            report.command
        ));
    }
    out
}
