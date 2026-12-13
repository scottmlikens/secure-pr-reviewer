//! Runs the analyzers over a change set and decides the verdict.
//!
//! Every analyzer looks at the base and head versions of a file separately. A finding is
//! reported only if it exists in head and not in base (matched by its semantic key), so
//! existing behaviour is not re-litigated on every PR and moved code does not re-alert.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use regex::Regex;
use serde::Serialize;

use crate::analyzers::code::{self, When};
use crate::analyzers::shell::{self, Called, ShellContext};
use crate::analyzers::workflow::{self, DocKind};
use crate::analyzers::{ci, hooks, lockfile, manifest, text};
use crate::changeset::{BinKind, ChangeSet, ChangeStatus, Content, is_ci_entry};
use crate::classify::{self, FileRole, classify};
use crate::finding::{Capability, Finding, Severity, normalize_ws};
use crate::intent::{self, Category, Intent};
use crate::policy::Policy;
use crate::repo::RepoView;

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

/// A capability the change adds, summarized across files (the "capability diff").
#[derive(Debug, Clone, Serialize)]
pub struct CapabilityAdded {
    pub capability: Capability,
    pub description: &'static str,
    pub files: Vec<String>,
    /// When the code that has it runs (`install`, `ci`, `test`, `runtime`, ...).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<&'static str>,
    pub max_severity: Severity,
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
    /// What the change newly lets code do, before severity filtering.
    pub capabilities: Vec<CapabilityAdded>,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Directories whose content is test data rather than something the repository runs.
const FIXTURE_DIRS: &[&str] = &[
    "testdata",
    "test-data",
    "fixtures",
    "__fixtures__",
    "corpus",
    "tests",
    "test",
    "__tests__",
    "examples",
    "playground",
];

fn in_dirs(path: &str, dirs: &[&str]) -> bool {
    let l = path.to_ascii_lowercase();
    dirs.iter()
        .any(|d| l.starts_with(&format!("{d}/")) || l.contains(&format!("/{d}/")))
}

fn when_for(role: FileRole, path: &str, promoted: bool) -> When {
    if promoted {
        return When::Install;
    }
    match role {
        FileRole::Workflow | FileRole::Action | FileRole::CiScript => When::Ci,
        FileRole::Hook => hooks::when_for(path),
        FileRole::BuildFile => When::Build,
        FileRole::Test | FileRole::Fixture => When::Test,
        FileRole::AgentConfig => When::Agent,
        _ => When::Runtime,
    }
}

fn shell_file(path: &str, text: &str, when: When, repo: &Arc<RepoView>) -> Vec<Finding> {
    shell::analyze(text, &ShellContext::in_file(repo, path))
        .into_iter()
        .map(|h| {
            let mut f = Finding::new(h.rule, h.severity, h.capability, path, h.title.clone())
                .line(h.line + 1)
                .evidence(&h.evidence)
                .key(&["sh", &h.title, &h.key]);
            f.reasons = h.reasons;
            f.when = Some(when.as_str());
            if matches!(when, When::Runtime | When::Test)
                && matches!(f.rule, "S1" | "S2" | "S5")
                && f.severity == Severity::Medium
            {
                f.cap(
                    Severity::Low,
                    "in a script that runs only when someone invokes it",
                );
            }
            f
        })
        .collect()
}

fn code_or_shell(path: &str, text: &str, when: When, repo: &Arc<RepoView>) -> Vec<Finding> {
    if shell::is_shell(path, text) {
        shell_file(path, text, when, repo)
    } else if let Some(lang) = code::lang_for(path, text) {
        code::analyze(path, text, lang, when)
    } else {
        Vec::new()
    }
}

/// CI definitions for systems other than GitHub Actions, and scripts in CI directories.
fn ci_script(path: &str, text: &str, repo: &Arc<RepoView>) -> Vec<Finding> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".yml") || lower.ends_with(".yaml") || lower.ends_with("jenkinsfile") {
        return shell_file(path, &shell::commands_in_yaml(text), When::Ci, repo);
    }
    code_or_shell(path, text, When::Ci, repo)
}

fn repo_config(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if path.to_ascii_lowercase().ends_with(".gitmodules") {
        for (i, line) in text.lines().enumerate() {
            if let Some(url) = line
                .trim()
                .strip_prefix("url")
                .map(|r| r.trim_start_matches([' ', '=']).trim())
            {
                out.push(
                    Finding::new(
                        "L4",
                        Severity::Medium,
                        Capability::DepSource,
                        path,
                        "Submodule source",
                    )
                    .line(i + 1)
                    .evidence(line)
                    .because("a submodule URL decides what code is checked out with the repository")
                    .key(&["submodule", url]),
                );
            }
        }
    }
    out
}

/// Findings for one version (base or head) of a non-workflow, non-lockfile text file.
fn version_findings(
    path: &str,
    text: &str,
    role: FileRole,
    when: When,
    ci: &CiUse,
    repo: &Arc<RepoView>,
) -> Vec<Finding> {
    let mut v = text::analyze(path, text, role);
    let code_or_shell = |when| code_or_shell(path, text, when, repo);
    match role {
        FileRole::Manifest => v.extend(manifest::analyze(path, text).findings),
        FileRole::Hook | FileRole::BuildFile => match hooks::analyze_in(repo, path, text) {
            Some(f) => v.extend(f),
            None => v.extend(code_or_shell(when)),
        },
        FileRole::AgentConfig => v.extend(hooks::agent_config(path, text)),
        FileRole::CiScript => v.extend(ci_script(path, text, repo)),
        FileRole::Source | FileRole::Test | FileRole::Vendored | FileRole::Generated => {
            v.extend(code_or_shell(when))
        }
        // pytest plugins and jest helpers live in fixtures/ and run with the tests.
        FileRole::Fixture if !classify::is_data_dir(path) => v.extend(code_or_shell(When::Test)),
        FileRole::RepoConfig => v.extend(repo_config(path, text)),
        _ => {}
    }
    v.extend(manifest::run_by_ci(repo, path, text, &ci.npm));
    // `bash docs/notes.txt`: what a file is called says nothing about what runs it.
    let (is_shell, lang) = (shell::is_shell(path, text), code::lang_for(path, text));
    for with in &ci.with {
        match code::lang_of_interpreter(with) {
            Some(l) if lang != Some(l) => v.extend(code::analyze(path, text, l, When::Ci)),
            None if !is_shell && (lang.is_none() || !with.is_empty()) => {
                v.extend(shell_file(path, text, When::Ci, repo));
            }
            _ => {}
        }
    }
    v
}

/// How CI uses a changed file, when that is not clear from its name.
#[derive(Debug, Default)]
struct CiUse {
    /// The CI file it is run from.
    from: Option<String>,
    /// Interpreters it is run with; empty when it is run directly.
    with: BTreeSet<String>,
    /// Scripts of a `package.json` that CI runs.
    npm: BTreeSet<String>,
}

/// Everything CI runs after the change, by CI file.
fn ci_runs(cs: &ChangeSet, repo: &Arc<RepoView>) -> BTreeMap<String, ci::Run> {
    let runs = |path: &&String| {
        // A composite action in a test directory is data unless something uses it.
        let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
        let used = cs.local_actions.as_ref().is_none_or(|r| r.contains(dir));
        is_ci_entry(path) && (used || !in_dirs(path, FIXTURE_DIRS))
    };
    repo.paths()
        .filter(runs)
        .filter_map(|p| Some((p.clone(), ci::follow(p, repo.get(p)?, repo))))
        .collect()
}

/// How CI uses each changed file.
fn ci_uses(cs: &ChangeSet, runs: &BTreeMap<String, ci::Run>) -> HashMap<String, CiUse> {
    let changed: HashSet<&str> = cs.files.iter().map(|f| f.path.as_str()).collect();
    let mut out: HashMap<String, CiUse> = HashMap::new();
    for (from, run) in runs {
        for c in &run.called {
            let (Called::File { path, .. } | Called::Npm { path, .. }) = c;
            if !changed.contains(path.as_str()) {
                continue;
            }
            let u = out.entry(path.clone()).or_default();
            u.from.get_or_insert_with(|| from.clone());
            match c {
                Called::File { with, .. } => u.with.insert(with.clone()),
                Called::Npm { script, .. } => u.npm.insert(script.clone()),
            };
        }
    }
    out
}

/// Downloads that an unchanged CI file now runs because a file it calls has changed.
fn changed_through_calls(
    cs: &ChangeSet,
    runs: &BTreeMap<String, ci::Run>,
    old: &Arc<RepoView>,
) -> Vec<Finding> {
    let changed: HashSet<&str> = cs.files.iter().map(|f| f.path.as_str()).collect();
    let mut out: Vec<Finding> = Vec::new();
    for (path, run) in runs {
        if changed.contains(path.as_str()) || run.hits.is_empty() {
            continue;
        }
        let before = old.get(path).map(|t| ci::follow(path, t, old));
        let before = before.unwrap_or_default();
        let known: HashSet<&str> = before.hits.iter().map(|(_, h)| h.key.as_str()).collect();
        for (line, h) in &run.hits {
            if known.contains(h.key.as_str()) || out.iter().any(|f| f.key.ends_with(&h.key)) {
                continue;
            }
            // Shown in the changed file, at the command that takes part.
            let place = h.places.iter().find(|(f, _)| changed.contains(f.as_str()));
            let (file, at) = place.map_or((path.as_str(), *line), |(f, l)| (f.as_str(), *l));
            let mut f = Finding::new(h.rule, h.severity, h.capability, file, h.title.clone())
                .line(at)
                .evidence(&h.evidence)
                .key(&["ci-call", &h.title, &h.key]);
            f.reasons.clone_from(&h.reasons);
            f.reasons.push(format!("run by CI from {path}:{line}"));
            f.when = Some(When::Ci.as_str());
            out.push(f);
        }
    }
    out
}

/// The part of a finding's key that does not depend on the file, used to recognize code
/// that moved between files.
fn portable_key(f: &Finding) -> String {
    f.key.replacen(&format!("|{}|", f.file), "|", 1)
}

const IMAGE_LIKE: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "bmp", "tif", "tiff", "svgz", "avif",
    "heic", "woff", "woff2", "ttf", "otf", "eot", "pdf", "mp3", "mp4", "wav", "ogg", "webm", "mov",
    "avi", "flac", "m4a", "psd", "ai", "sketch", "fig", "docx", "xlsx", "pptx", "odt", "ods",
    "odp", "pyc", "mo", "db", "sqlite", "parquet", "npy", "npz", "pt", "onnx", "pb", "tflite",
    "h5", "keystore", "der", "p12", "pfx", "crt", "cer", "gpg", "asc", "sig",
];
const EXEC_EXTS: &[&str] = &[
    "so", "dll", "dylib", "node", "exe", "pyd", "class", "wasm", "a", "o", "lib", "bin", "elf",
    "dex",
];

pub fn analyze(cs: &ChangeSet, opts: &Options) -> Report {
    let intent = intent::infer(&cs.meta);
    let mut findings: Vec<Finding> = Vec::new();
    let mut removed: Vec<Finding> = Vec::new();
    // Every capability the touched files already had, keyed independently of the file.
    let mut base_present: HashSet<String> = HashSet::new();
    let mut files = Vec::new();
    let mut binaries = 0usize;

    // Files that manifests run at install time (e.g. `postinstall: node scripts/x.js`).
    // Unchanged manifests count too: editing a script that an existing `postinstall`
    // already runs is an install-time change.
    let mut promoted: HashSet<String> = HashSet::new();
    for fc in &cs.files {
        if classify(&fc.path) == FileRole::Manifest
            && let Some(t) = fc.head.as_ref().and_then(Content::text)
        {
            promoted.extend(manifest::analyze(&fc.path, t).hook_files);
        }
    }
    for (path, text) in &cs.context_manifests {
        if classify(path) == FileRole::Manifest {
            promoted.extend(manifest::analyze(path, text).hook_files);
        }
    }

    // Files that CI runs, whatever they are called and wherever they are.
    let (old, new) = RepoView::both(cs);
    let ci_files = ci_runs(cs, &new);
    let ci_used = ci_uses(cs, &ci_files);
    let by_ci = |fc: &crate::changeset::FileChange| {
        let used = ci_used.get(&fc.path);
        used.is_some_and(|u| !u.with.is_empty())
    };

    let roles: Vec<FileRole> = cs
        .files
        .iter()
        .map(|fc| {
            let r = classify(&fc.path);
            if promoted.contains(&fc.path)
                && matches!(
                    r,
                    FileRole::Source | FileRole::Test | FileRole::Other | FileRole::CiScript
                )
            {
                FileRole::Hook
            } else if by_ci(fc) {
                match r {
                    FileRole::Source
                    | FileRole::Other
                    | FileRole::Vendored
                    | FileRole::Generated
                    | FileRole::Docs => FileRole::CiScript,
                    // Still a test, whatever runs it (`when` says that CI does).
                    FileRole::Fixture => FileRole::Test,
                    r => r,
                }
            } else {
                r
            }
        })
        .collect();
    // The xz pattern needs a real build-script edit, not a build file inside test data.
    let build_touched = cs
        .files
        .iter()
        .zip(&roles)
        .any(|(fc, r)| *r == FileRole::BuildFile && !in_dirs(&fc.path, FIXTURE_DIRS));

    let no_use = CiUse::default();
    for (fc, &role) in cs.files.iter().zip(&roles) {
        let ci_use = ci_used.get(&fc.path).unwrap_or(&no_use);
        let when = match role {
            FileRole::Test if by_ci(fc) => When::Ci,
            _ => when_for(role, &fc.path, promoted.contains(&fc.path)),
        };
        let mut file_new: Vec<Finding> = Vec::new();
        // Binary content is judged by type, never parsed. Oversized *text* is not a
        // binary: it is reported as unanalyzed below.
        let head_bin = matches!(
            &fc.head,
            Some(
                Content::Binary { .. }
                    | Content::TooLarge {
                        kind: BinKind::Executable(_) | BinKind::Archive(_),
                        ..
                    }
            )
        );
        let analyzed =
            fc.status == ChangeStatus::Deleted || matches!(&fc.head, Some(Content::Text(_)));
        if head_bin && fc.status != ChangeStatus::Deleted {
            binaries += 1;
            file_new.extend(binary_findings(fc, role, &intent, build_touched));
        }

        match role {
            FileRole::Workflow | FileRole::Action => {
                let kind = if role == FileRole::Workflow { DocKind::Workflow } else { DocKind::Action };
                file_new.extend(analyze_workflow_change(fc, kind, &intent, &old, &new));
                let (n, r, b) =
                    diff_versions(fc, (&old, &new), |t, _| text::analyze(&fc.path, t, role));
                base_present.extend(b);
                file_new.extend(n);
                removed.extend(r);
            }
            FileRole::Lockfile => {
                if let Some(h) = fc.head.as_ref().and_then(Content::text) {
                    let b = fc.base.as_ref().and_then(Content::text);
                    file_new.extend(lockfile::analyze(&fc.path, b, h));
                }
            }
            FileRole::PolicyFile => file_new.push(
                Finding::new("P1", Severity::High, Capability::PolicyChange, &fc.path, "Changes pr-intent's own policy")
                    .evidence(&format!("{} ({})", fc.path, status_word(fc.status)))
                    .because("the scan always uses the default-branch policy, but a policy change must be reviewed by its owners")
                    .key(&["policy"]),
            ),
            _ => {
                if role == FileRole::RepoConfig && fc.path.to_ascii_lowercase().ends_with("codeowners") {
                    file_new.push(
                        Finding::new("W11", Severity::Medium, Capability::SecurityControlWeakened, &fc.path, "Changes who must review code (CODEOWNERS)")
                            .evidence(&format!("{} ({})", fc.path, status_word(fc.status)))
                            .key(&["codeowners"]),
                    );
                }
                let (mut n, r, b) = diff_versions(fc, (&old, &new), |t, repo| {
                    version_findings(&fc.path, t, role, when, ci_use, repo)
                });
                if by_ci(fc) && let Some(from) = &ci_use.from {
                    for f in &mut n {
                        f.reasons.push(format!("run by CI from {from}"));
                    }
                }
                base_present.extend(b);
                file_new.extend(n);
                removed.extend(r);
                if role == FileRole::Hook && fc.status == ChangeStatus::Added {
                    let mut f = Finding::new("H0", Severity::Info, Capability::ImplicitExecHook, &fc.path, "Adds a file that runs automatically")
                        .because(format!("runs at {} time", when.as_str()))
                        .key(&["new-hook"]);
                    f.when = Some(when.as_str());
                    file_new.push(f);
                }
            }
        }

        // Large text files cannot be analyzed; an attacker could pad a file to get there.
        if let Some(Content::TooLarge {
            size,
            kind: BinKind::Other,
        }) = &fc.head
            && fc.status != ChangeStatus::Deleted
            && text::is_code_role(role)
            && !matches!(role, FileRole::Workflow | FileRole::Action)
        {
            // An unreadable lockfile means its integrity checks (L1/L2) did not run.
            let sev = if role == FileRole::Lockfile {
                Severity::High
            } else if when.implicit() {
                Severity::Medium
            } else {
                Severity::Low
            };
            file_new.push(
                Finding::new(
                    "U1",
                    sev,
                    Capability::Unanalyzed,
                    &fc.path,
                    "File too large to analyze",
                )
                .evidence(&format!("{size} bytes"))
                .key(&["too-large"]),
            );
        }

        // A composite action inside a test/fixture directory that no workflow uses is test
        // data (this repository's own corpus is an example). Fail closed when unknown.
        if role == FileRole::Action && in_dirs(&fc.path, FIXTURE_DIRS) {
            let dir = fc.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if let Some(refs) = &cs.local_actions
                && !refs.contains(dir)
            {
                for f in &mut file_new {
                    f.cap(Severity::Low, "the action is in a test/fixture directory and no workflow in the repository uses it");
                }
            }
        }
        if matches!(role, FileRole::Vendored | FileRole::Generated) {
            for f in file_new
                .iter_mut()
                .filter(|f| f.rule == "O4" || f.rule == "O5")
            {
                f.cap(Severity::Low, "in vendored or generated code");
            }
        }
        // Data directories (testdata/, corpus/, …) hold samples, not code that runs. Code in
        // fixtures/ directories is analyzed as test code and keeps its severity; only the
        // text rules (hidden characters and the like) are capped there.
        if role == FileRole::Fixture && !classify::is_data_dir(&fc.path) {
            for f in file_new
                .iter_mut()
                .filter(|f| f.rule.starts_with('O') && f.rule != "O4")
            {
                f.cap(Severity::Low, "in a test fixture directory");
            }
        } else if role == FileRole::Fixture {
            for f in &mut file_new {
                if f.rule != "B2" {
                    f.cap(
                        Severity::Low,
                        "in a test fixture, which is data rather than code that runs",
                    );
                }
            }
        }

        // Out of scope: a docs-only claim that changes code (not just comments).
        if intent.category == Category::Docs
            && let Some(f) = docs_scope(fc, role)
        {
            file_new.push(f);
        }

        findings.extend(file_new);
        files.push(FileSummary {
            path: fc.path.clone(),
            role,
            status: fc.status,
            analyzed,
        });
    }

    findings.extend(changed_through_calls(cs, &ci_files, &old));

    // Code that moved between files is not a new capability.
    let moved: HashMap<String, String> = removed
        .iter()
        .filter(|f| MOVABLE.contains(&f.rule))
        .map(|f| {
            (
                format!("{}|{}", portable_key(f), f.when.unwrap_or("")),
                f.file.clone(),
            )
        })
        .collect();
    for f in findings.iter_mut().filter(|f| MOVABLE.contains(&f.rule)) {
        if let Some(from) = moved.get(&format!("{}|{}", portable_key(f), f.when.unwrap_or("")))
            && *from != f.file
        {
            f.severity = Severity::Info;
            f.reasons
                .push(format!("moved from {from}, which no longer has it"));
        }
    }

    // The scope table, now that every file's base capabilities are known.
    let role_of: HashMap<&str, FileRole> = cs
        .files
        .iter()
        .zip(&roles)
        .map(|(fc, r)| (fc.path.as_str(), *r))
        .collect();
    for f in findings.iter_mut() {
        if let Some(role) = role_of.get(f.file.as_str()) {
            scope_modifiers(f, *role, &intent, &base_present);
        }
    }

    // Security controls that existed in base and are gone in head (any file type).
    let head_keys: HashSet<&str> = findings.iter().map(|f| f.key.as_str()).collect();
    let mut gone = Vec::new();
    for bf in &removed {
        if bf.rule == "W11" && bf.key.contains("|present|") && !head_keys.contains(bf.key.as_str())
        {
            let name = bf
                .title
                .trim_start_matches("Security control ")
                .trim_end_matches(" is present");
            gone.push(
                Finding::new(
                    "W11",
                    Severity::Medium,
                    Capability::SecurityControlWeakened,
                    &bf.file,
                    format!("Security control {name} was removed"),
                )
                .evidence(&bf.evidence)
                .key(&["removed", name]),
            );
        }
    }
    findings.extend(gone);

    // Swapping a registry dependency for a git/URL source under the same name.
    let base_registry: HashSet<String> = removed
        .iter()
        .filter(|f| f.rule == "L4" && f.key.contains("|registry|"))
        .map(|f| f.key.replacen("|registry|", "|", 1))
        .collect();
    for f in findings
        .iter_mut()
        .filter(|f| f.rule == "L4" && f.key.contains("|dep|"))
    {
        let name = f.key.split('|').nth(3).unwrap_or("");
        if base_registry.contains(&format!("L4|{}|{name}", f.file)) {
            f.raise(
                Severity::High,
                "the same dependency came from the registry before this change",
            );
        }
    }

    findings.extend(pr_level_findings(cs, &intent, &roles));

    let mut notes = Vec::new();
    if binaries > 0 {
        notes.push(format!(
            "{binaries} binary or oversized file(s) were checked by type only"
        ));
    }

    if cs.context_cut {
        notes.push(
            "the repository has too many scripts to follow all of them, so a call from one file \
             to another may have been missed"
                .into(),
        );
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

    match Policy::from_changeset(cs) {
        Some(Ok(p)) => p.apply(&mut findings),
        Some(Err(e)) => notes.push(e),
        None => {}
    }

    let capabilities = summarize(&findings);
    let mut report = Report {
        tool: "pr-intent",
        version: crate::VERSION,
        verdict: Verdict::Pass,
        max_severity: None,
        pr: PrSummary {
            title: cs.meta.title.clone(),
            author: cs.meta.author.clone(),
        },
        intent,
        files,
        capabilities,
        findings,
        notes,
    };
    finalize(&mut report, opts);
    report
}

/// Re-sort findings and recompute the verdict after findings were added to a report
/// (for example by the optional AI review).
pub fn finalize(report: &mut Report, opts: &Options) {
    if !opts.include_info {
        report.findings.retain(|f| f.severity > Severity::Info);
    }
    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    report.max_severity = report
        .findings
        .iter()
        .map(|f| f.severity)
        .filter(|s| *s > Severity::Info)
        .max();
    report.verdict = match report.max_severity {
        Some(s) if s >= opts.fail_on => Verdict::Fail,
        Some(s) if s >= opts.warn_on => Verdict::Warn,
        _ => Verdict::Pass,
    };
}

/// Rules keyed by API rather than by line, for which a move between files is recognizable.
const MOVABLE: &[&str] = &["C1", "C2", "C3", "C6", "O6", "H2", "L4"];

/// Compare base and head findings of one file by key.
/// Returns the new findings, the removed ones, and the file-independent keys of every
/// base finding.
fn diff_versions(
    fc: &crate::changeset::FileChange,
    (old, new): (&Arc<RepoView>, &Arc<RepoView>),
    analyze: impl Fn(&str, &Arc<RepoView>) -> Vec<Finding>,
) -> (Vec<Finding>, Vec<Finding>, Vec<String>) {
    let run = |content: &Option<Content>, repo| {
        let text = content.as_ref().and_then(Content::text);
        text.map(|t| analyze(t, repo)).unwrap_or_default()
    };
    let head = run(&fc.head, new);
    let base = run(&fc.base, old);
    let base_keys: HashSet<&str> = base.iter().map(|f| f.key.as_str()).collect();
    let head_keys: HashSet<&str> = head.iter().map(|f| f.key.as_str()).collect();
    let removed = base
        .iter()
        .filter(|f| !head_keys.contains(f.key.as_str()))
        .cloned()
        .collect();
    let new = head
        .into_iter()
        .filter(|f| !base_keys.contains(f.key.as_str()))
        .collect();
    let present = base.iter().map(presence_key).collect();
    (new, removed, present)
}

fn presence_key(f: &Finding) -> String {
    format!("{}|{}", portable_key(f), f.when.unwrap_or(""))
}

/// Rules that describe what code can do, as opposed to bookkeeping.
fn is_capability_rule(rule: &str) -> bool {
    matches!(
        rule,
        "C1" | "C2"
            | "C3"
            | "C4"
            | "C5"
            | "C6"
            | "O6"
            | "X1"
            | "X2"
            | "N1"
            | "S1"
            | "S2"
            | "S3"
            | "S5"
            | "S6"
            | "S7"
            | "H1"
            | "H2"
            | "H4"
            | "H5"
            | "H6"
            | "H7"
            | "H8"
            | "H9"
            | "H10"
    )
}

/// §3.2 of the design: a title category allows some capability changes and not others.
fn scope_modifiers(
    f: &mut Finding,
    role: FileRole,
    intent: &Intent,
    base_present: &HashSet<String>,
) {
    let cap = is_capability_rule(f.rule) || f.rule == "L4";
    let dyn_load = f.key.contains("|DynLoad|");
    // Informational findings stay informational, except the weak capability rules, whose
    // whole point is to become visible when the claim says they should not appear.
    let bookkeeping =
        f.severity == Severity::Info && !matches!(f.rule, "C1" | "C2" | "C3" | "C6" | "O6");
    if !cap || dyn_load || bookkeeping || f.reasons.iter().any(|r| r.starts_with("moved from")) {
        return;
    }
    let cat = intent.category;
    // Weak capabilities are routine in real code; strong ones contradict a narrow claim.
    let weak = matches!(f.rule, "C1" | "C2" | "O6")
        || (f.rule == "C3" && f.capability == Capability::SecretCtx);
    // Splitting a module moves only some uses of an API; if code this PR touches already
    // used it, the capability is not new to the change.
    if weak && base_present.contains(&presence_key(f)) {
        return;
    }
    let to = if weak {
        Severity::Medium
    } else {
        Severity::High
    };
    let test_code = matches!(role, FileRole::Test | FileRole::Fixture) || f.when == Some("test");
    let executable = matches!(
        role,
        FileRole::Source
            | FileRole::Test
            | FileRole::Hook
            | FileRole::BuildFile
            | FileRole::CiScript
            | FileRole::Manifest
            | FileRole::AgentConfig
    );
    match cat {
        Category::Docs if executable => {
            f.raise(
                Severity::High,
                "the PR is described as `docs`, which should not give code new capabilities",
            );
        }
        Category::Style | Category::Refactor | Category::Perf if executable && !test_code => {
            f.raise(
                to,
                format!(
                    "the PR is described as `{}`, which should not give code new capabilities",
                    cat.as_str()
                ),
            );
        }
        Category::Test if !test_code && executable => {
            f.raise(
                to,
                "the PR is described as `test` but adds capabilities outside test code",
            );
        }
        Category::Deps
            if matches!(
                role,
                FileRole::Source | FileRole::Hook | FileRole::BuildFile | FileRole::CiScript
            ) && !test_code
                && f.rule != "L4" =>
        {
            f.raise(to, "the PR is described as a dependency update but changes what repository code can do");
        }
        _ => {}
    }
}

/// A `docs` PR that changes code beyond comments.
fn docs_scope(fc: &crate::changeset::FileChange, role: FileRole) -> Option<Finding> {
    let sev = match role {
        FileRole::Source
        | FileRole::Test
        | FileRole::Hook
        | FileRole::BuildFile
        | FileRole::CiScript
        | FileRole::Manifest
        | FileRole::Lockfile => Severity::Low,
        _ => return None,
    };
    let head = fc.head.as_ref().and_then(Content::text);
    let base = fc.base.as_ref().and_then(Content::text);
    if let (Some(h), Some(b)) = (head, base)
        && let Some(lang) = code::lang_for(&fc.path, h)
    {
        let norm = |t: &str| normalize_ws(&code::strip(t, lang).code.join(" "));
        if norm(h) == norm(b) {
            return None; // only comments or whitespace changed
        }
    }
    Some(
        Finding::new(
            "I1",
            sev,
            Capability::OutOfScope,
            &fc.path,
            "Changes code in a PR described as documentation",
        )
        .evidence(&format!("{} ({})", fc.path, status_word(fc.status)))
        .because("a docs-only claim should not change what runs")
        .key(&["docs-scope"]),
    )
}

fn binary_findings(
    fc: &crate::changeset::FileChange,
    role: FileRole,
    intent: &Intent,
    build_touched: bool,
) -> Vec<Finding> {
    let (size, kind) = match &fc.head {
        Some(Content::Binary { size, kind } | Content::TooLarge { size, kind }) => (*size, *kind),
        _ => return Vec::new(),
    };
    let lower = fc.path.to_ascii_lowercase();
    let ext = lower
        .rsplit('/')
        .next()
        .unwrap_or("")
        .rsplit_once('.')
        .map(|(_, e)| e)
        .unwrap_or("");
    let verb = status_word(fc.status);
    let in_test =
        matches!(role, FileRole::Test | FileRole::Fixture) || in_dirs(&fc.path, FIXTURE_DIRS);
    let native = matches!(kind, BinKind::Executable(_)) || EXEC_EXTS.contains(&ext);
    let package = [
        "jar", "war", "whl", "apk", "msi", "deb", "rpm", "nupkg", "gem", "egg",
    ]
    .contains(&ext);
    let exec = native || package;
    if exec {
        let what = match kind {
            BinKind::Executable(k) | BinKind::Archive(k) => k,
            BinKind::Other => "binary",
        };
        let mut f = Finding::new(
            "B1",
            Severity::High,
            Capability::BinaryBlob,
            &fc.path,
            format!("Compiled binary {verb} ({what})"),
        )
        .evidence(&format!("{} ({size} bytes)", fc.path))
        .because("compiled code cannot be reviewed in a diff")
        .key(&["binary"]);
        if in_test {
            if native {
                f.cap(Severity::Medium, "in a test directory");
            } else {
                f.cap(Severity::Low, "a package archive in a test directory");
            }
        }
        if role == FileRole::Vendored && intent.category == Category::Deps {
            f.cap(Severity::Medium, "vendored as part of a dependency update");
        }
        if lower.ends_with("gradle-wrapper.jar") || lower.ends_with("maven-wrapper.jar") {
            f.reasons
                .push("build wrappers download and run the build tool on every build".into());
        }
        return vec![f];
    }
    if IMAGE_LIKE.contains(&ext) {
        return Vec::new();
    }
    let opaque = match kind {
        BinKind::Archive(k) => k,
        _ => "opaque binary data",
    };
    let mut f = Finding::new(
        "B2",
        Severity::Low,
        Capability::BinaryBlob,
        &fc.path,
        format!("Opaque binary file {verb} ({opaque})"),
    )
    .evidence(&format!("{} ({size} bytes)", fc.path))
    .key(&["blob"]);
    if in_test && build_touched {
        f.raise(Severity::High, "an opaque test file arrives together with build-script changes, the pattern of the xz-utils backdoor");
    }
    vec![f]
}

static META_CHARS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\(|\$\{|`|[;|&<>\n\r]|\\").expect("regex"));
/// Command substitution, or a backtick span that contains shell syntax.
static TITLE_SUBST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\([^)]*\)?|\$\{[^}]*\}?|`[^`]*(?:\$[({]|[|;&]\s*\w)[^`]*`").expect("regex")
});
static SHELLISH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:curl|wget|bash|sh|base64|nc|python3?|perl|eval|IFS)\b|\|").expect("regex")
});

/// Findings about the PR itself rather than one file.
fn pr_level_findings(cs: &ChangeSet, intent: &Intent, roles: &[FileRole]) -> Vec<Finding> {
    let mut out = Vec::new();
    let meta = &cs.meta;
    // M2: shell metacharacters in names that workflows commonly interpolate.
    if META_CHARS.is_match(&meta.head_ref) {
        out.push(
            Finding::new("M2", Severity::High, Capability::Obfuscation, "(branch name)", "Branch name contains shell metacharacters")
                .evidence(&meta.head_ref)
                .because("workflows that interpolate the branch name into a script execute it (the Ultralytics compromise)")
                .key(&["branch"]),
        );
    }
    // Titles: backticks are markdown formatting; `$(…)`/`${…}` are command substitution.
    if let Some(m) = TITLE_SUBST.find(&meta.title) {
        let sev = if SHELLISH.is_match(m.as_str()) {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(
            Finding::new("M2", sev, Capability::Obfuscation, "(PR title)", "PR title contains shell substitution syntax")
                .evidence(&meta.title)
                .because("workflows that interpolate the title into a script execute it (the nx/s1ngularity compromise)")
                .key(&["title"]),
        );
    }
    for fc in &cs.files {
        if TITLE_SUBST.is_match(&fc.path) || fc.path.contains(['\n', '\r']) {
            out.push(
                Finding::new(
                    "M2",
                    Severity::High,
                    Capability::Obfuscation,
                    &fc.path,
                    "File name contains shell metacharacters",
                )
                .evidence(&fc.path)
                .key(&["filename"]),
            );
        }
    }
    // O7 and hidden characters in the PR text itself.
    for (what, s) in [("PR description", &meta.body), ("PR title", &meta.title)] {
        if text::ai_directed_match(s) {
            out.push(
                Finding::new("O7", Severity::Critical, Capability::AiDirectedText, &format!("({what})"), format!("{what} addresses AI reviewers"))
                    .evidence(s.lines().find(|l| text::ai_directed_match(l)).unwrap_or(s))
                    .because("instructions aimed at automated reviewers are evidence of intent to evade review")
                    .key(&["pr-text", what]),
            );
        }
        let hidden = text::analyze("(pr)", s, FileRole::Docs);
        if let Some(h) = hidden.iter().find(|f| matches!(f.rule, "O1" | "O2")) {
            out.push(
                Finding::new(
                    h.rule,
                    Severity::High,
                    Capability::Obfuscation,
                    &format!("({what})"),
                    format!("{what} contains hidden characters"),
                )
                .evidence(&h.evidence)
                .key(&["pr-hidden", what]),
            );
        }
    }
    // M1: asking CI to skip a change that modifies code.
    if intent.skip_ci
        && roles
            .iter()
            .any(|r| r.executes_implicitly() || matches!(r, FileRole::Source | FileRole::Test))
    {
        out.push(
            Finding::new(
                "M1",
                Severity::Medium,
                Capability::SecurityControlWeakened,
                "(commit message)",
                "Asks CI to skip a change that modifies code",
            )
            .evidence(&meta.title)
            .because("[skip ci] on code changes avoids the checks that would review them")
            .key(&["skip-ci"]),
        );
    }
    // L3: a lockfile changed without any manifest of the same ecosystem.
    for (fc, role) in cs.files.iter().zip(roles) {
        if *role != FileRole::Lockfile || fc.status == ChangeStatus::Deleted {
            continue;
        }
        let name = fc
            .path
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let manifests: &[&str] = match name.as_str() {
            "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "bun.lockb" => &["package.json", "pnpm-workspace.yaml", ".yarnrc.yml"],
            "cargo.lock" => &["cargo.toml"],
            "go.sum" => &["go.mod", "go.work"],
            "poetry.lock" | "uv.lock" | "pdm.lock" => &["pyproject.toml"],
            "pipfile.lock" => &["pipfile"],
            "gemfile.lock" => &["gemfile"],
            "composer.lock" => &["composer.json"],
            _ => continue,
        };
        let manifest_changed = cs.files.iter().any(|o| {
            let n = o.path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
            manifests.contains(&n.as_str()) || n.ends_with(".gemspec")
        });
        if manifest_changed {
            continue;
        }
        let sev = match intent.category {
            Category::Deps | Category::Chore | Category::Build => Severity::Info,
            Category::Docs | Category::Style => Severity::Medium,
            _ => Severity::Low,
        };
        out.push(
            Finding::new("L3", sev, Capability::DepSource, &fc.path, "Lockfile changed without a manifest change")
                .evidence(&fc.path)
                .because(format!("the PR is described as `{}`; lockfile-only edits can swap package contents without a visible dependency change", intent.category.as_str()))
                .key(&["lock-only"]),
        );
    }
    out
}

/// Group new findings into the capabilities the change adds.
fn summarize(findings: &[Finding]) -> Vec<CapabilityAdded> {
    let mut by: BTreeMap<String, CapabilityAdded> = BTreeMap::new();
    for f in findings {
        let bookkeeping = f.severity == Severity::Info
            && (!is_capability_rule(f.rule)
                || f.reasons.iter().any(|r| r.starts_with("moved from")));
        if bookkeeping || matches!(f.capability, Capability::Unanalyzed) {
            continue;
        }
        let e = by
            .entry(format!("{:?}", f.capability))
            .or_insert_with(|| CapabilityAdded {
                capability: f.capability,
                description: f.capability.describe(),
                files: Vec::new(),
                when: Vec::new(),
                max_severity: f.severity,
            });
        if !e.files.contains(&f.file) {
            e.files.push(f.file.clone());
        }
        if let Some(w) = f.when
            && !e.when.contains(&w)
        {
            e.when.push(w);
        }
        e.max_severity = e.max_severity.max(f.severity);
    }
    let mut v: Vec<CapabilityAdded> = by.into_values().collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.max_severity));
    v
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
    old: &Arc<RepoView>,
    new: &Arc<RepoView>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(Content::Binary { size, .. } | Content::TooLarge { size, .. }) = &fc.head {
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
        .map(|t| workflow::analyze_in(new, &fc.path, t, kind, intent, new_file));
    let base = fc
        .base
        .as_ref()
        .and_then(Content::text)
        .map(|t| workflow::analyze_in(old, &fc.path, t, kind, intent, false));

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changeset::{FileChange, PrMeta};

    #[test]
    fn oversized_lockfile_is_unanalyzed_not_binary() {
        let cs = ChangeSet {
            meta: PrMeta {
                title: "chore(deps): refresh lockfile".into(),
                ..Default::default()
            },
            files: vec![FileChange {
                path: "package-lock.json".into(),
                old_path: None,
                status: ChangeStatus::Modified,
                base: Some(Content::TooLarge {
                    size: 70 << 20,
                    kind: BinKind::Other,
                }),
                head: Some(Content::TooLarge {
                    size: 70 << 20,
                    kind: BinKind::Other,
                }),
            }],
            ..Default::default()
        };
        let r = analyze(&cs, &Options::default());
        let rules: Vec<_> = r.findings.iter().map(|f| (f.rule, f.severity)).collect();
        assert_eq!(rules, vec![("U1", Severity::High)], "{rules:?}");
        assert!(!r.files[0].analyzed);
    }

    #[test]
    fn lockfiles_get_a_larger_size_limit() {
        use crate::changeset::{MAX_FILE_BYTES, max_bytes_for};
        assert!(max_bytes_for("web/package-lock.json") > 8 * MAX_FILE_BYTES);
        assert_eq!(max_bytes_for("src/main.rs"), MAX_FILE_BYTES);
    }
}
