//! Regression corpus: real-world-style malicious and benign changes with the verdict and
//! findings we expect. Every rule change is checked against the whole corpus.
//!
//! Fixture layout:
//! ```text
//! corpus/<malicious|benign>/<name>/
//!   pr.json        {"title": …, "body": …, "author": …}
//!   base/…         files before the change (omit for added files)
//!   head/…         files after the change (omit for deleted files)
//!   expected.json  {"verdict": "fail|warn|pass", "must": [{"rule": "X1", "min": "critical"}], "must_not": ["S5"]}
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::changeset::load_fixture;
use crate::engine::{Options, Report, analyze};
use crate::finding::Severity;

#[derive(Debug, Deserialize)]
pub struct Expected {
    pub verdict: String,
    #[serde(default)]
    pub must: Vec<Must>,
    /// Rules that must not fire at `low` or above.
    #[serde(default)]
    pub must_not: Vec<String>,
    #[serde(default)]
    pub why: String,
}

#[derive(Debug, Deserialize)]
pub struct Must {
    pub rule: String,
    #[serde(default)]
    pub min: Option<String>,
}

pub struct FixtureResult {
    pub name: String,
    pub problems: Vec<String>,
    pub report: Report,
}

impl FixtureResult {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

pub fn find_fixtures(root: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    collect(root, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if dir.join("expected.json").is_file() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            collect(&entry.path(), out)?;
        }
    }
    Ok(())
}

pub fn run_fixture(dir: &Path, root: &Path) -> Result<FixtureResult> {
    let cs = load_fixture(dir)?;
    let expected: Expected = serde_json::from_str(
        &std::fs::read_to_string(dir.join("expected.json")).context("reading expected.json")?,
    )
    .with_context(|| format!("parsing {}", dir.join("expected.json").display()))?;
    let report = analyze(&cs, &Options::default());
    let mut problems = Vec::new();

    if report.verdict.as_str() != expected.verdict {
        problems.push(format!(
            "verdict: expected {}, got {}",
            expected.verdict,
            report.verdict.as_str()
        ));
    }
    for m in &expected.must {
        let min = m
            .min
            .as_deref()
            .and_then(Severity::parse)
            .unwrap_or(Severity::Low);
        if !report
            .findings
            .iter()
            .any(|f| f.rule == m.rule && f.severity >= min)
        {
            let got: Vec<String> = report
                .findings
                .iter()
                .filter(|f| f.rule == m.rule)
                .map(|f| f.severity.as_str().to_string())
                .collect();
            problems.push(format!(
                "missing {} at >= {} (got: {:?})",
                m.rule,
                min.as_str(),
                got
            ));
        }
    }
    for rule in &expected.must_not {
        for f in report
            .findings
            .iter()
            .filter(|f| f.rule == rule.as_str() && f.severity >= Severity::Low)
        {
            problems.push(format!(
                "unexpected {} {} at {}:{}: {}",
                f.severity.as_str(),
                f.rule,
                f.file,
                f.line.unwrap_or(0),
                f.title
            ));
        }
    }
    let name = dir.strip_prefix(root).unwrap_or(dir).display().to_string();
    Ok(FixtureResult {
        name,
        problems,
        report,
    })
}
