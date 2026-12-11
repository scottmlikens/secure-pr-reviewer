//! Runs the analyzers over a change set and decides the verdict.
//!
//! Every analyzer looks at the base and head versions of a file separately. A finding is
//! reported only if it exists in head and not in base (matched by its semantic key), so
//! existing behaviour is not re-litigated on every PR and moved code does not re-alert.

use std::collections::{BTreeSet, HashSet};

use serde::Serialize;

use crate::analyzers::workflow::{self, DocKind};
use crate::changeset::{ChangeSet, ChangeStatus, Content};
use crate::classify::{FileRole, classify};
use crate::finding::{Capability, Finding, Severity};
use crate::intent::{self, Intent};

#[derive(Debug, Clone)]
pub struct Options {
    /// Findings at or above this severity fail the check.
    pub fail_on: Severity,
    /// Findings at or above this severity (but below `fail_on`) produce a warning.
    pub warn_on: Severity,
    /// Include informational findings in the report.
    pub include_info: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            fail_on: Severity::High,
            warn_on: Severity::Medium,
            include_info: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Warn => "warn",
            Verdict::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileSummary {
    pub path: String,
    pub role: FileRole,
    pub status: ChangeStatus,
    /// Whether a v0.1 analyzer looked at this file.
    pub analyzed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrSummary {
    pub title: String,
    pub author: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
    pub pr: PrSummary,
    pub intent: Intent,
    pub files: Vec<FileSummary>,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

pub fn analyze(cs: &ChangeSet, opts: &Options) -> Report {
    let intent = intent::infer(&cs.meta);
    let mut findings = Vec::new();
    let mut files = Vec::new();
    let mut unanalyzed_roles = BTreeSet::new();

    for fc in &cs.files {
        let role = classify(&fc.path);
        let mut analyzed = true;
        match role {
            FileRole::Workflow | FileRole::Action => {
                let kind = if role == FileRole::Workflow { DocKind::Workflow } else { DocKind::Action };
                findings.extend(analyze_workflow_change(fc, kind, &intent));
            }
            FileRole::PolicyFile => findings.push(
                Finding::new("P1", Severity::High, Capability::PolicyChange, &fc.path, "Changes pr-intent's own policy")
                    .evidence(&format!("{} ({})", fc.path, status_word(fc.status)))
                    .because("the scan always uses the default-branch policy, but a policy change must be reviewed by its owners")
                    .key(&["policy"]),
            ),
            FileRole::RepoConfig if fc.path.to_ascii_lowercase().ends_with("codeowners") => findings.push(
                Finding::new("W11", Severity::Medium, Capability::SecurityControlWeakened, &fc.path, "Changes who must review code (CODEOWNERS)")
                    .evidence(&format!("{} ({})", fc.path, status_word(fc.status)))
                    .key(&["codeowners"]),
            ),
            _ => {
                analyzed = false;
                unanalyzed_roles.insert(role.as_str());
            }
        }
        files.push(FileSummary {
            path: fc.path.clone(),
            role,
            status: fc.status,
            analyzed,
        });
    }

    let mut notes = Vec::new();
    if !unanalyzed_roles.is_empty() {
        let n = files.iter().filter(|f| !f.analyzed).count();
        notes.push(format!(
            "{n} changed file(s) ({}) have no analyzer in this version; source, hook, manifest and lockfile analyzers are planned next",
            unanalyzed_roles.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }

    // GitHub workflow lockfiles (.github/workflows/actions.lock) resolve tag references to
    // commits, so an unpinned `uses:` is not floating. TODO(week 3): when scanning through
    // the API, also check for an unchanged lockfile on the head ref.
    let has_lockfile = cs
        .files
        .iter()
        .any(|f| f.path == ".github/workflows/actions.lock" && f.status != ChangeStatus::Deleted);
    if has_lockfile {
        for f in findings
            .iter_mut()
            .filter(|f| f.rule == "W6" && f.key.ends_with("|unpinned"))
        {
            f.cap(
                Severity::Info,
                "tag is resolved to a commit by the workflow lockfile",
            );
        }
    }

    if !opts.include_info {
        findings.retain(|f| f.severity > Severity::Info);
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    let max_severity = findings
        .iter()
        .map(|f| f.severity)
        .filter(|s| *s > Severity::Info)
        .max();
    let verdict = match max_severity {
        Some(s) if s >= opts.fail_on => Verdict::Fail,
        Some(s) if s >= opts.warn_on => Verdict::Warn,
        _ => Verdict::Pass,
    };

    Report {
        tool: "pr-intent",
        version: crate::VERSION,
        verdict,
        max_severity,
        pr: PrSummary {
            title: cs.meta.title.clone(),
            author: cs.meta.author.clone(),
        },
        intent,
        files,
        findings,
        notes,
    }
}

fn status_word(s: ChangeStatus) -> &'static str {
    match s {
        ChangeStatus::Added => "added",
        ChangeStatus::Modified => "modified",
        ChangeStatus::Deleted => "deleted",
        ChangeStatus::Renamed => "renamed",
    }
}

fn analyze_workflow_change(
    fc: &crate::changeset::FileChange,
    kind: DocKind,
    intent: &Intent,
) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(Content::Binary { size } | Content::TooLarge { size }) = &fc.head {
        out.push(
            Finding::new(
                "U1",
                Severity::Medium,
                Capability::Unanalyzed,
                &fc.path,
                "Workflow content could not be analyzed",
            )
            .evidence(&format!("binary or oversized content ({size} bytes)"))
            .key(&["unanalyzable"]),
        );
        return out;
    }
    let new_file = matches!(fc.status, ChangeStatus::Added);
    let head = fc
        .head
        .as_ref()
        .and_then(Content::text)
        .map(|t| workflow::analyze(&fc.path, t, kind, intent, new_file));
    let base = fc
        .base
        .as_ref()
        .and_then(Content::text)
        .map(|t| workflow::analyze(&fc.path, t, kind, intent, false));

    let base_keys: HashSet<&str> = base
        .iter()
        .flat_map(|b| b.findings.iter().map(|f| f.key.as_str()))
        .collect();
    let head_keys: HashSet<&str> = head
        .iter()
        .flat_map(|h| h.findings.iter().map(|f| f.key.as_str()))
        .collect();

    let mut new: Vec<Finding> = head
        .iter()
        .flat_map(|h| h.findings.iter())
        .filter(|f| !base_keys.contains(f.key.as_str()))
        .cloned()
        .collect();

    // A job that used to declare permissions and no longer does falls back to the
    // repository default (often write-all on older repos).
    for f in new.iter_mut() {
        if f.rule == "W1"
            && let Some(job) = f.key.strip_suffix("|implicit")
            && base_keys.contains(format!("{job}|explicit").as_str())
        {
            f.raise(
                Severity::Medium,
                "the job previously declared explicit permissions; removing them falls back to the repository default",
            );
        }
    }

    // Security controls that existed in base and are gone in head.
    if let Some(b) = &base {
        for bf in &b.findings {
            if bf.rule == "W11"
                && bf.key.contains("|present|")
                && !head_keys.contains(bf.key.as_str())
            {
                let name = bf
                    .title
                    .trim_start_matches("Security control ")
                    .trim_end_matches(" is present");
                let mut f = Finding::new(
                    "W11",
                    Severity::Medium,
                    Capability::SecurityControlWeakened,
                    &fc.path,
                    format!("Security control {name} was removed"),
                )
                .evidence(&bf.evidence)
                .because(format!(
                    "was at line {} of the base version",
                    bf.line.unwrap_or(0)
                ))
                .key(&["removed", name]);
                // Swapping one security control for another (e.g. attest-build-provenance
                // -> attest) is a migration, not a removal.
                if let Some(replacement) = new
                    .iter()
                    .find(|n| n.rule == "W11" && n.key.contains("|present|"))
                {
                    let r = replacement
                        .title
                        .trim_start_matches("Security control ")
                        .trim_end_matches(" is present");
                    f.cap(Severity::Low, format!("replaced by {r} in the same change"));
                }
                out.push(f);
            }
        }
    }

    // W10: a docs/lint-looking workflow that gains privileges.
    if let Some(h) = &head
        && h.docsish
    {
        let mut gained: Vec<&'static str> = Vec::new();
        for f in &new {
            if let Some(g) = privileged_gain(f)
                && !gained.contains(&g)
            {
                gained.push(g);
            }
        }
        if !gained.is_empty() {
            let mut f = Finding::new(
                "W10",
                Severity::Critical,
                Capability::CiPermission,
                &fc.path,
                format!(
                    "`{}` looks like a docs/lint workflow but gains privileged capabilities",
                    h.label
                ),
            )
            .evidence(&format!("name: {}", h.label))
            .key(&["docsish"]);
            for g in &gained {
                f = f.because(format!("now {g}"));
            }
            out.push(f.because("a harmless-sounding name is how the HashiCorp `docs-link-check` probe was disguised"));
        }
    }

    out.extend(new);
    out
}

/// Capabilities strong enough to contradict a docs/lint-sounding name. Merely using a
/// secret or an OIDC-consuming action is common in legitimate docs workflows.
fn privileged_gain(f: &Finding) -> Option<&'static str> {
    match f.rule {
        "W1" if f.key.ends_with("|*") => Some("gets a write-all token"),
        "W3" if f.severity >= Severity::High => Some("runs on a self-hosted runner"),
        "W4" if f.key.contains("|tojson|") => Some("serializes every secret"),
        "X1" => Some("sends secrets or environment data off the runner"),
        "S1" if f.severity >= Severity::Medium => Some("uploads data to a suspicious host"),
        "S2" => Some("dumps the environment"),
        "S3" => Some("mints or exchanges identity tokens by hand"),
        "S5" if f.severity >= Severity::High => Some("executes downloaded or decoded code"),
        "S6" => Some("reads credential files"),
        "S7" => Some("encodes secrets into the log"),
        _ => None,
    }
}
