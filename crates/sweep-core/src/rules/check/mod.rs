//! Load-time validation: what a rule must prove before it exists.
//!
//! These are the checks that make the rule catalog safe to review rather than
//! safe to trust. They run on every start, so a hand-edited pack in
//! `~/.config/sweep/rules.d` is held to the same standard as the built-ins.
//!
//! Every check answers a question that a reader of the TOML would otherwise
//! have to answer by hand:
//!
//! 1. Is the root absolute, variable-free apart from the six bases, and free of
//!    `..`?
//! 2. Does the root land inside something sweep never deletes?
//! 3. Is the root so broad that a single rule would mean "clean everything"?
//! 4. Can the user read why this target is safe?
//! 5. Is the id unique, and does the section exist?
//! 6. Does `keep_days = 0` come with an explicit "this is regenerable"?
//! 7. Is privilege confined to the system section?

use std::path::Path;

use crate::paths::depth;
use crate::plan::RuleId;
use crate::policy;
use crate::rules::glob::Pattern;
use crate::rules::schema::{OneOrMany, RawRule};
use crate::rules::template::Template;
use crate::rules::{Kind, Privilege, Requirement, Rule, Section, Source};
use crate::Xdg;

/// A stable identifier for the kind of load failure, so `--json` consumers and
/// tests do not match on prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleErrorKind {
    Toml,
    NoRules,
    ReadFailed,
    BadId,
    DuplicateId,
    UnknownSection,
    UnknownKind,
    UnsupportedKind,
    BadPrivilege,
    Template,
    ProtectedRoot,
    BareRoot,
    MissingEvidence,
    ZeroKeepDays,
    UnsafeRetention,
    RootPrivilege,
    MissingPattern,
    UnusedPattern,
    BadPattern,
    MissingKeepVersions,
    UnusedKeepVersions,
    BadKeepVersions,
    MissingKeepLink,
    UnusedKeepLink,
    BadKeepLink,
    VersionsLayout,
    IgnoredKeepDays,
    Requirement,
    BadDepth,
    TrashLayout,
    RootGlob,
}

impl RuleErrorKind {
    pub fn code(self) -> &'static str {
        match self {
            RuleErrorKind::Toml => "toml",
            RuleErrorKind::NoRules => "no_rules",
            RuleErrorKind::ReadFailed => "read_failed",
            RuleErrorKind::BadId => "bad_id",
            RuleErrorKind::DuplicateId => "duplicate_id",
            RuleErrorKind::UnknownSection => "unknown_section",
            RuleErrorKind::UnknownKind => "unknown_kind",
            RuleErrorKind::UnsupportedKind => "unsupported_kind",
            RuleErrorKind::BadPrivilege => "bad_privilege",
            RuleErrorKind::Template => "template",
            RuleErrorKind::ProtectedRoot => "protected_root",
            RuleErrorKind::BareRoot => "bare_root",
            RuleErrorKind::MissingEvidence => "missing_evidence",
            RuleErrorKind::ZeroKeepDays => "zero_keep_days",
            RuleErrorKind::UnsafeRetention => "unsafe_retention",
            RuleErrorKind::RootPrivilege => "root_privilege",
            RuleErrorKind::MissingPattern => "missing_pattern",
            RuleErrorKind::UnusedPattern => "unused_pattern",
            RuleErrorKind::BadPattern => "bad_pattern",
            RuleErrorKind::MissingKeepVersions => "missing_keep_versions",
            RuleErrorKind::UnusedKeepVersions => "unused_keep_versions",
            RuleErrorKind::BadKeepVersions => "bad_keep_versions",
            RuleErrorKind::MissingKeepLink => "missing_keep_link",
            RuleErrorKind::UnusedKeepLink => "unused_keep_link",
            RuleErrorKind::BadKeepLink => "bad_keep_link",
            RuleErrorKind::VersionsLayout => "versions_layout",
            RuleErrorKind::IgnoredKeepDays => "ignored_keep_days",
            RuleErrorKind::Requirement => "requirement",
            RuleErrorKind::BadDepth => "bad_depth",
            RuleErrorKind::TrashLayout => "trash_layout",
            RuleErrorKind::RootGlob => "root_glob",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub kind: RuleErrorKind,
    pub pack: String,
    pub rule: Option<String>,
    pub message: String,
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.rule {
            Some(rule) => write!(f, "{}: {rule}: {}", self.pack, self.message),
            None => write!(f, "{}: {}", self.pack, self.message),
        }
    }
}

impl std::error::Error for RuleError {}

fn fail(
    kind: RuleErrorKind,
    pack: &str,
    rule: Option<&str>,
    message: impl Into<String>,
) -> RuleError {
    RuleError {
        kind,
        pack: pack.to_string(),
        rule: rule.map(str::to_string),
        message: message.into(),
    }
}

/// Upper bound on `max_depth`. Eight levels cover every real cache layout; a
/// larger number is either a typo or an attempt to walk a home directory.
const MAX_DEPTH_LIMIT: usize = 32;

/// Compiles one raw rule, or explains exactly which invariant it broke.
pub fn compile(raw: RawRule, pack: &str, xdg: &Xdg) -> Result<Rule, RuleError> {
    let RawRule {
        id,
        section,
        kind,
        root,
        evidence,
        recoverable,
        keep_days,
        keep_versions,
        keep_link,
        requires,
        privilege,
        exclude,
        pattern,
        enabled,
        max_depth,
    } = raw;

    let id = RuleId::new(&id)
        .map_err(|error| fail(RuleErrorKind::BadId, pack, Some(&id), error.to_string()))?;
    let label = id.as_str().to_string();

    let section = Section::parse(&section).ok_or_else(|| {
        fail(
            RuleErrorKind::UnknownSection,
            pack,
            Some(&label),
            format!(
                "unknown section {section:?}; expected one of {}",
                Section::ALL
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    })?;

    let kind = Kind::parse(&kind).map_err(|note| match note {
        Some(note) => fail(RuleErrorKind::UnsupportedKind, pack, Some(&label), note),
        None => fail(
            RuleErrorKind::UnknownKind,
            pack,
            Some(&label),
            format!(
                "unknown kind {kind:?}; expected one of {}",
                Kind::ALL
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    })?;

    let privilege = Privilege::parse(&privilege).ok_or_else(|| {
        fail(
            RuleErrorKind::BadPrivilege,
            pack,
            Some(&label),
            format!("privilege {privilege:?} must be \"user\" or \"root\""),
        )
    })?;

    let template = Template::parse(&root).map_err(|error| {
        fail(
            RuleErrorKind::Template,
            pack,
            Some(&label),
            error.to_string(),
        )
    })?;
    let expanded = template.literal_prefix(xdg);

    // A wildcard in a root is a small mechanism with a narrow job: versioned
    // cache directories such as `~/.cache/Google/AndroidStudio<version>`. These
    // four checks are what keep it from becoming "delete everything below here".
    // The last segment must name a target, the literal prefix must be deep
    // enough that the wildcard is not the first thing below `$HOME`, the kind
    // must be one that walks a directory, and the elevated child must never see
    // a pattern it cannot re-derive.
    if template.has_glob() {
        if !matches!(
            kind,
            Kind::DirSweep | Kind::DirAge | Kind::ToolCache | Kind::FilePattern | Kind::ReportOnly
        ) {
            return Err(fail(
                RuleErrorKind::RootGlob,
                pack,
                Some(&label),
                format!(
                    "kind = \"{kind}\" reads one fixed layout, so root {root:?} cannot be a pattern"
                ),
            ));
        }
        if !template.last_segment_has_literal() {
            return Err(fail(
                RuleErrorKind::RootGlob,
                pack,
                Some(&label),
                format!(
                    "root {root:?} ends in a wildcard; name the directory the rule takes, not \
                     every child of a parent"
                ),
            ));
        }
        if depth(&expanded) < 3 {
            return Err(fail(
                RuleErrorKind::RootGlob,
                pack,
                Some(&label),
                format!(
                    "root {root:?} expands from {}; a wildcard needs a literal prefix at least \
                     three components deep",
                    expanded.display()
                ),
            ));
        }
        if privilege == Privilege::Root {
            return Err(fail(
                RuleErrorKind::RootGlob,
                pack,
                Some(&label),
                format!(
                    "root {root:?} is a pattern; privilege = \"root\" needs a literal root the \
                     elevated child can re-derive"
                ),
            ));
        }
    }

    // Patterns are compiled before the root checks because the one home-rooted
    // shape that is allowed depends on what the patterns can match.
    let patterns: Vec<String> = pattern.map(OneOrMany::into_vec).unwrap_or_default();
    if kind == Kind::FilePattern && patterns.is_empty() {
        return Err(fail(
            RuleErrorKind::MissingPattern,
            pack,
            Some(&label),
            "kind = \"file-pattern\" needs at least one pattern".to_string(),
        ));
    }
    if kind != Kind::FilePattern && !patterns.is_empty() {
        return Err(fail(
            RuleErrorKind::UnusedPattern,
            pack,
            Some(&label),
            format!("pattern is only read by kind = \"file-pattern\", not \"{kind}\""),
        ));
    }
    let patterns = compile_patterns(patterns, pack, &label, "pattern")?;
    let exclude = compile_patterns(exclude, pack, &label, "exclude")?;

    // `keep_versions` is the retention of `pkg-cache` and `versions`. It is
    // required there and refused everywhere else, for the same reason `pattern`
    // is: a key the engine does not read would be printed by `rules list` as a
    // promise the run never keeps.
    let keep_versions =
        match (kind, keep_versions) {
            (Kind::PkgCache, None) => return Err(fail(
                RuleErrorKind::MissingKeepVersions,
                pack,
                Some(&label),
                "kind = \"pkg-cache\" needs keep_versions: how many versions of each package stay"
                    .to_string(),
            )),
            (Kind::Versions, None) => return Err(fail(
                RuleErrorKind::MissingKeepVersions,
                pack,
                Some(&label),
                "kind = \"versions\" needs keep_versions: how many entries of the directory stay"
                    .to_string(),
            )),
            (Kind::PkgCache | Kind::Versions, Some(0)) => {
                return Err(fail(
                    RuleErrorKind::BadKeepVersions,
                    pack,
                    Some(&label),
                    "keep_versions = 0 would leave no version of anything; use at least 1"
                        .to_string(),
                ))
            }
            (Kind::PkgCache | Kind::Versions, Some(count)) => Some(count),
            (_, Some(_)) => {
                return Err(fail(
                    RuleErrorKind::UnusedKeepVersions,
                    pack,
                    Some(&label),
                    format!(
                        "keep_versions is only read by kind = \"pkg-cache\" and \"versions\", \
                         not \"{kind}\""
                    ),
                ))
            }
            (_, None) => None,
        };

    // `keep_link` is what makes a `versions` sweep safe rather than tidy: the
    // newest entry is not necessarily the live one, because a launcher may still
    // point at the previous version while an update is being unpacked, or at an
    // older one the user pinned. Naming the launcher turns "keep the newest" into
    // "keep the newest and the one in use", and a launcher that cannot be read
    // plans nothing at all.
    let keep_link = match (kind, keep_link) {
        (Kind::Versions, None) => {
            return Err(fail(
                RuleErrorKind::MissingKeepLink,
                pack,
                Some(&label),
                "kind = \"versions\" needs keep_link: the launcher whose target must survive, \
                 such as \"{home}/.local/bin/tool\""
                    .to_string(),
            ))
        }
        (Kind::Versions, Some(raw)) => {
            let template = Template::parse(&raw).map_err(|error| {
                fail(
                    RuleErrorKind::BadKeepLink,
                    pack,
                    Some(&label),
                    format!("keep_link {raw:?}: {error}"),
                )
            })?;
            if template.has_glob() {
                return Err(fail(
                    RuleErrorKind::BadKeepLink,
                    pack,
                    Some(&label),
                    format!(
                        "keep_link {raw:?} is a pattern; name the one launcher whose target is \
                         in use"
                    ),
                ));
            }
            Some(template)
        }
        (_, Some(_)) => {
            return Err(fail(
                RuleErrorKind::UnusedKeepLink,
                pack,
                Some(&label),
                format!("keep_link is only read by kind = \"versions\", not \"{kind}\""),
            ))
        }
        (_, None) => None,
    };

    // The remaining checks are ordered from "this would be catastrophic" to
    // "this would be confusing", so a rule with several problems reports the
    // one that matters.
    if kind.deletes() {
        if let Some(protected) = policy::match_root(&expanded) {
            return Err(fail(
                RuleErrorKind::ProtectedRoot,
                pack,
                Some(&label),
                format!(
                    "root {} is protected ({}); a rule cannot opt out of the compile-time list",
                    expanded.display(),
                    protected.why
                ),
            ));
        }
        // `~/.cache` is the one base directory whose entire content is
        // disposable by the XDG definition. Everything else would let one rule
        // mean "delete the user's data". `$HOME` itself is handled below, where
        // it is narrow enough to be safe.
        if expanded != xdg.cache && expanded != xdg.home {
            if let Some(what) = policy::match_identity(&expanded, xdg) {
                return Err(fail(
                    RuleErrorKind::BareRoot,
                    pack,
                    Some(&label),
                    format!(
                        "root {} is the {what}; name a directory below it",
                        expanded.display()
                    ),
                ));
            }
        }
        // `$HOME` is the narrowest root that is still a home directory, and only
        // two kinds may name it. `file-pattern` names literal text
        // (`.xsession-errors*` is a target; `*` is a way to delete a home
        // directory one file at a time). `project-artifacts` has no pattern and
        // does not need one: it never names a file to delete, it finds a project
        // by its manifest and then removes the build output that manifest
        // produced. The bound is `max_depth <= 6` and, below, a retention that is
        // never zero.
        if expanded == xdg.home {
            let allowed = (kind == Kind::FilePattern || kind == Kind::ProjectArtifacts)
                && max_depth.unwrap_or(8) <= 6;
            let literal = patterns.iter().all(Pattern::has_literal);
            if !allowed {
                return Err(fail(
                    RuleErrorKind::BareRoot,
                    pack,
                    Some(&label),
                    format!(
                        "root {} is the home directory; only kind = \"file-pattern\" or \
                         \"project-artifacts\" with max_depth <= 6 may use it",
                        expanded.display()
                    ),
                ));
            }
            if kind == Kind::FilePattern && !literal {
                return Err(fail(
                    RuleErrorKind::BadPattern,
                    pack,
                    Some(&label),
                    "a home-rooted pattern must name literal text, not only wildcards".to_string(),
                ));
            }
        }
        if depth(&expanded) < 2 {
            return Err(fail(
                RuleErrorKind::BareRoot,
                pack,
                Some(&label),
                format!(
                    "root {} is too broad; a deleting rule needs a directory inside it",
                    expanded.display()
                ),
            ));
        }
        // A base directory may only be touched with a retention window, so a
        // broad rule can never become "empty the cache, always".
        if (expanded == xdg.cache || expanded == xdg.runtime) && !matches!(kind, Kind::DirAge) {
            return Err(fail(
                RuleErrorKind::BareRoot,
                pack,
                Some(&label),
                format!(
                    "root {} is a base directory; only kind = \"dir-age\" may sweep it",
                    expanded.display()
                ),
            ));
        }
    } else {
        // Report-only never deletes, so a protected root is readable. The
        // pseudo-filesystems are the exception: walking them can block on a
        // device read or descend into an unbounded kernel view.
        for pseudo in ["/proc", "/sys", "/dev"] {
            if crate::paths::is_within(Path::new(pseudo), &expanded) {
                return Err(fail(
                    RuleErrorKind::BareRoot,
                    pack,
                    Some(&label),
                    format!("root {} is a kernel pseudo-filesystem", expanded.display()),
                ));
            }
        }
        if expanded == Path::new("/") {
            return Err(fail(
                RuleErrorKind::BareRoot,
                pack,
                Some(&label),
                "root / would walk the whole filesystem".to_string(),
            ));
        }
    }

    if kind.needs_evidence() && evidence.trim().is_empty() {
        return Err(fail(
            RuleErrorKind::MissingEvidence,
            pack,
            Some(&label),
            "kind needs a non-empty evidence line: why is it safe to delete here?".to_string(),
        ));
    }

    // The hub writes a blob first and the snapshot link second, and its
    // `.incomplete` files are updated in place while a download runs. A
    // retention of zero would treat both as leftovers the instant they exist,
    // so the kind refuses to load without a real window.
    if kind == Kind::HfCache && keep_days == 0 {
        return Err(fail(
            RuleErrorKind::UnsafeRetention,
            pack,
            Some(&label),
            "kind = \"hf-cache\" needs keep_days > 0: a blob with no snapshot link may belong \
             to a download that has not finished, so \"everything right now\" is not a safe rule"
                .to_string(),
        ));
    }

    // A home-rooted project sweep removes build directories wherever the walk
    // finds them, and "everything right now" would take the `node_modules` of the
    // project the user is in the middle of. Any positive window is allowed; zero
    // is not, and the way to purge one directory now is to root a rule at it.
    if kind == Kind::ProjectArtifacts && expanded == xdg.home && keep_days == 0 {
        return Err(fail(
            RuleErrorKind::UnsafeRetention,
            pack,
            Some(&label),
            "a home-rooted kind = \"project-artifacts\" needs keep_days > 0: every build \
             directory below $HOME is a project someone may be working in right now"
                .to_string(),
        ));
    }

    // Emptying the trash is the one deletion whose target is user data by
    // definition, so it is not declared regenerable and the zero-retention check
    // does not apply. It still passes the open-file and mount checks at plan
    // time, and the user confirms the whole trash in the preview.
    if keep_days == 0 && !recoverable && kind != Kind::TrashEmpty {
        return Err(fail(
            RuleErrorKind::ZeroKeepDays,
            pack,
            Some(&label),
            "keep_days = 0 deletes anything not currently open; set recoverable = true to say so"
                .to_string(),
        ));
    }

    // `trash-empty` reads one fixed layout: `{data}/Trash/files` paired with
    // `{data}/Trash/info`. Any other root, a retention, a depth bound or a
    // pattern would describe work the kind does not do, and a rule that states
    // one thing while doing another is worse than a refusal.
    if kind == Kind::TrashEmpty {
        if template.raw() != "{data}/Trash" {
            return Err(fail(
                RuleErrorKind::TrashLayout,
                pack,
                Some(&label),
                format!(
                    "kind = \"trash-empty\" reads \"{{data}}/Trash\" and nothing else, not {root:?}"
                ),
            ));
        }
        if keep_days > 0 {
            return Err(fail(
                RuleErrorKind::TrashLayout,
                pack,
                Some(&label),
                "kind = \"trash-empty\" empties the whole trash, so keep_days would be reported \
                 but never applied; set keep_days = 0"
                    .to_string(),
            ));
        }
        if max_depth.is_some() || !patterns.is_empty() || !exclude.is_empty() {
            return Err(fail(
                RuleErrorKind::TrashLayout,
                pack,
                Some(&label),
                "kind = \"trash-empty\" takes no max_depth, pattern or exclude: it empties every \
                 paired entry in the trash"
                    .to_string(),
            ));
        }
        if privilege != Privilege::User {
            return Err(fail(
                RuleErrorKind::TrashLayout,
                pack,
                Some(&label),
                "kind = \"trash-empty\" is user-owned: another user's trash is not yours to empty"
                    .to_string(),
            ));
        }
    }

    // A version directory has one shape: the entries are the versions and the
    // retention is a count. An `exclude` inside one entry would leave a
    // half-installed version behind, which looks installed and is not, and
    // `max_depth` describes a walk the kind does not do - it walks each entry it
    // is about to take, not the root.
    if kind == Kind::Versions && (max_depth.is_some() || !exclude.is_empty()) {
        return Err(fail(
            RuleErrorKind::VersionsLayout,
            pack,
            Some(&label),
            "kind = \"versions\" takes no max_depth or exclude: it keeps a count of whole \
             entries and never leaves part of one behind"
                .to_string(),
        ));
    }

    // A declared retention that the engine never reads is worse than no
    // retention: `rules list` would print "30d" while the run deleted a file
    // downloaded an hour ago. `dir-sweep` and `tool-cache` mean "everything",
    // so a retention only belongs on `dir-age`, `file-pattern` or `report-only`.
    if keep_days > 0 && matches!(kind, Kind::DirSweep | Kind::ToolCache) {
        return Err(fail(
            RuleErrorKind::IgnoredKeepDays,
            pack,
            Some(&label),
            format!(
                "kind = \"{kind}\" removes everything it finds, so keep_days = {keep_days} \
                 would be reported but never applied; use kind = \"dir-age\" or set keep_days = 0"
            ),
        ));
    }

    // A `root` rule outside `system` is refused: only the system section has a
    // privileged plan-and-apply path, so a root rule anywhere else could never
    // delete anything. Report-only is exempt, because it never contributes a
    // plan item, and a root-owned tree such as `/var/lib/docker` or
    // `/.snapshots` cannot even be read without it.
    if privilege == Privilege::Root && section != Section::System && kind.deletes() {
        return Err(fail(
            RuleErrorKind::RootPrivilege,
            pack,
            Some(&label),
            format!(
                "privilege = \"root\" is only allowed in section \"system\", not \"{section}\""
            ),
        ));
    }
    // `versions` is user-owned by construction: the elevated child re-derives a
    // rule's selection, and a version directory whose launcher it would have to
    // read belongs to the user who owns that launcher. The child's allowlist
    // never names this kind, so a root rule would preview items it can never
    // apply - refused here instead.
    if privilege == Privilege::Root && kind == Kind::Versions {
        return Err(fail(
            RuleErrorKind::RootPrivilege,
            pack,
            Some(&label),
            "kind = \"versions\" is user-owned: the launcher it reads is a path in the \
             user's home, not one the elevated child can judge"
                .to_string(),
        ));
    }

    let requires = requires
        .into_iter()
        .map(|raw| {
            Requirement::parse(&raw).map_err(|message| {
                fail(
                    RuleErrorKind::Requirement,
                    pack,
                    Some(&label),
                    format!("requirement {raw:?}: {message}"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let max_depth = max_depth.unwrap_or(8);
    if max_depth == 0 || max_depth > MAX_DEPTH_LIMIT {
        return Err(fail(
            RuleErrorKind::BadDepth,
            pack,
            Some(&label),
            format!("max_depth must be between 1 and {MAX_DEPTH_LIMIT}, got {max_depth}"),
        ));
    }

    Ok(Rule {
        id,
        section,
        kind,
        root: template,
        evidence,
        recoverable,
        keep_days,
        keep_versions,
        keep_link,
        requires,
        privilege,
        exclude,
        patterns,
        enabled,
        max_depth,
    })
}

fn compile_patterns(
    raw: Vec<String>,
    pack: &str,
    rule: &str,
    field: &str,
) -> Result<Vec<Pattern>, RuleError> {
    raw.into_iter()
        .map(|source| {
            Pattern::new(&source).map_err(|error| {
                fail(
                    RuleErrorKind::BadPattern,
                    pack,
                    Some(rule),
                    format!("{field} {source:?}: {error}"),
                )
            })
        })
        .collect()
}

/// Reads `~/.config/sweep/rules.d/*.toml` in file-name order.
///
/// The overlay may add rules only. Replacing a built-in rule by id is refused in
/// [`crate::rules::RuleSet::from_sources`], because "same id, different root" is how a
/// configuration file would widen what the compile-time policy allows.
pub fn user_sources(xdg: &Xdg) -> Result<Vec<Source>, Vec<RuleError>> {
    let directory = xdg.config_dir().join("rules.d");
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(vec![fail(
                RuleErrorKind::ReadFailed,
                &directory.display().to_string(),
                None,
                error.to_string(),
            )])
        }
    };

    let mut paths = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                return Err(vec![fail(
                    RuleErrorKind::ReadFailed,
                    &directory.display().to_string(),
                    None,
                    error.to_string(),
                )])
            }
        };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();

    let mut sources = Vec::new();
    for path in paths {
        match std::fs::read_to_string(&path) {
            Ok(body) => sources.push(Source::new(path.display().to_string(), body)),
            Err(error) => {
                return Err(vec![fail(
                    RuleErrorKind::ReadFailed,
                    &path.display().to_string(),
                    None,
                    error.to_string(),
                )])
            }
        }
    }
    Ok(sources)
}

#[cfg(test)]
mod tests;
