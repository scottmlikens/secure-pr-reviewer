//! Repository policy (`.github/pr-intent.yml`).
//!
//! The policy is read from the **base** revision only, so a pull request can never relax
//! the rules it is judged by; edits to the policy itself are reported (P1). It can ignore
//! specific rules for specific paths, with a stated reason. It can never hide a critical
//! finding.
//!
//! ```yaml
//! version: 1
//! ignore:
//!   - rules: [N1, C4]
//!     paths: ["crates/core/src/analyzers/**"]
//!     reason: indicator lists and attack samples used as test inputs
//! ```

use regex::Regex;
use saphyr::{LoadableYamlNode, MarkedYaml};

use crate::analyzers::workflow::{get, items, scalar, strings};
use crate::finding::{Finding, Severity};

pub const POLICY_PATHS: &[&str] = &[
    ".github/pr-intent.yml",
    ".github/pr-intent.yaml",
    ".pr-intent.yml",
    ".pr-intent.yaml",
];

#[derive(Debug, Clone)]
struct Ignore {
    rules: Vec<String>,
    paths: Vec<Regex>,
    reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    ignores: Vec<Ignore>,
}

/// Convert a path glob (`*`, `**`, `?`) to an anchored regex.
pub fn glob_to_regex(glob: &str) -> Option<Regex> {
    let mut re = String::from("^");
    let chars: Vec<char> = glob.trim_start_matches("./").chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    re.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    re.push_str(".*");
                    i += 2;
                }
                continue;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    re.push('$');
    Regex::new(&re).ok()
}

impl Policy {
    /// The policy from the change set's base revision: `None` when there is none, an
    /// error message when it does not parse (callers then apply nothing).
    pub fn from_changeset(cs: &crate::changeset::ChangeSet) -> Option<Result<Policy, String>> {
        cs.policy.as_ref().map(|(path, text)| {
            Policy::parse(text).map_err(|e| format!("{path} (base branch) was not applied: {e}"))
        })
    }

    /// Parse a policy. Errors are returned as text; the caller reports them and proceeds
    /// with an empty policy (nothing ignored), which is the safe direction.
    pub fn parse(text: &str) -> Result<Policy, String> {
        let docs = MarkedYaml::load_from_str(text).map_err(|e| format!("invalid YAML: {e}"))?;
        let Some(doc) = docs.first() else {
            return Ok(Policy::default());
        };
        let mut p = Policy::default();
        let Some(list) = get(doc, "ignore") else {
            return Ok(p);
        };
        let entries = items(list);
        if entries.is_empty() && scalar(list).is_some() {
            return Err("`ignore` must be a list".into());
        }
        for (n, item) in entries.into_iter().enumerate() {
            let rules = get(item, "rules").map(strings).unwrap_or_default();
            let globs = get(item, "paths").map(strings).unwrap_or_default();
            let reason = get(item, "reason")
                .and_then(scalar)
                .unwrap_or_default()
                .trim()
                .to_string();
            if rules.is_empty() || globs.is_empty() || reason.is_empty() {
                return Err(format!(
                    "ignore entry {} needs `rules`, `paths` and a `reason`",
                    n + 1
                ));
            }
            if rules.iter().any(|r| r == "*") {
                return Err(format!(
                    "ignore entry {}: rules must be listed explicitly",
                    n + 1
                ));
            }
            let mut paths = Vec::new();
            for g in &globs {
                paths.push(glob_to_regex(g).ok_or_else(|| format!("bad path glob {g:?}"))?);
            }
            p.ignores.push(Ignore {
                rules,
                paths,
                reason,
            });
        }
        Ok(p)
    }

    /// Downgrade findings the policy ignores to informational.
    pub fn apply(&self, findings: &mut [Finding]) {
        for f in findings.iter_mut() {
            if f.severity >= Severity::Critical {
                continue;
            }
            if let Some(ig) = self.ignores.iter().find(|ig| {
                ig.rules.iter().any(|r| r == f.rule) && ig.paths.iter().any(|p| p.is_match(&f.file))
            }) {
                f.severity = Severity::Info;
                f.reasons
                    .push(format!("ignored by repository policy: {}", ig.reason));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Capability;

    #[test]
    fn globs() {
        let r = glob_to_regex("crates/**/analyzers/*.rs").unwrap_or_else(|| panic!());
        assert!(r.is_match("crates/core/src/analyzers/shell.rs"));
        assert!(!r.is_match("crates/core/src/analyzers/x/shell.rs"));
        let r = glob_to_regex("**/testdata/**").unwrap_or_else(|| panic!());
        assert!(r.is_match("testdata/a") && r.is_match("x/testdata/a/b"));
    }

    #[test]
    fn ignores_but_never_critical() {
        let p = Policy::parse(
            "version: 1\nignore:\n  - rules: [N1]\n    paths: [\"src/**\"]\n    reason: IOC list\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let mut fs = vec![
            Finding::new("N1", Severity::High, Capability::NetEgress, "src/a.rs", "x"),
            Finding::new(
                "N1",
                Severity::Critical,
                Capability::NetEgress,
                "src/a.rs",
                "x",
            ),
            Finding::new(
                "C4",
                Severity::High,
                Capability::CredFileRead,
                "src/a.rs",
                "x",
            ),
        ];
        p.apply(&mut fs);
        let sev: Vec<_> = fs.iter().map(|f| f.severity).collect();
        assert_eq!(
            sev,
            vec![Severity::Info, Severity::Critical, Severity::High]
        );
        assert!(
            Policy::parse("ignore:\n  - rules: ['*']\n    paths: [x]\n    reason: y\n").is_err()
        );
        assert!(Policy::parse("ignore:\n  - rules: [N1]\n    paths: [x]\n").is_err());
    }
}
