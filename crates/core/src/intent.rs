//! What the PR *claims* to be, derived deterministically from its title, body and author.
//!
//! The PR text is attacker-controlled. We only ever reduce it to a small enum so that
//! nothing the author writes can be interpreted as an instruction, and so the claim can
//! be compared mechanically with what the diff actually does.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::changeset::PrMeta;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Docs,
    Style,
    Refactor,
    Test,
    Deps,
    Ci,
    Build,
    Chore,
    Release,
    Perf,
    Revert,
    Feat,
    Fix,
    Unknown,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Docs => "docs",
            Category::Style => "style",
            Category::Refactor => "refactor",
            Category::Test => "test",
            Category::Deps => "deps",
            Category::Ci => "ci",
            Category::Build => "build",
            Category::Chore => "chore",
            Category::Release => "release",
            Category::Perf => "perf",
            Category::Revert => "revert",
            Category::Feat => "feat",
            Category::Fix => "fix",
            Category::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntentSource {
    ConventionalCommit,
    Keyword,
    BotAuthor,
    None,
}

#[derive(Debug, Clone, Serialize)]
pub struct Intent {
    pub category: Category,
    pub source: IntentSource,
    /// The title or body mentions releasing, publishing or deploying.
    pub release_related: bool,
    /// `[skip ci]` or similar. Suspicious on any change that touches code.
    pub skip_ci: bool,
    pub wip: bool,
}

impl Intent {
    /// Categories that claim to add no new runtime behaviour. A privileged capability
    /// appearing under one of these is a mismatch between what is said and what is done.
    pub fn claims_no_new_behavior(&self) -> bool {
        matches!(
            self.category,
            Category::Docs | Category::Style | Category::Refactor | Category::Test | Category::Perf
        )
    }

    /// Like [`Self::claims_no_new_behavior`], but also counts vague maintenance claims
    /// (`chore:`, dependency bumps) that should not be granting new privileges either.
    pub fn claims_maintenance_only(&self) -> bool {
        self.claims_no_new_behavior() || matches!(self.category, Category::Chore | Category::Deps)
    }
}

static CONVENTIONAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\[[^\]]*\]\s*)*([A-Za-z]+)(?:\(([^)]*)\))?!?\s*:\s*").expect("regex")
});

/// Keyword fallbacks, checked in order (first match wins).
static KEYWORDS: LazyLock<Vec<(Regex, Category)>> = LazyLock::new(|| {
    // Order matters: a title that names CI ("Add test workflow") is CI work, not a test.
    let table: &[(&str, Category)] = &[
        (
            // A version, not the `(#123)` that GitHub appends to a title.
            r"\b(bump|upgrade|update)\b.*\b(from|to)\b.*[^#\w.]v?\d",
            Category::Deps,
        ),
        (
            r"\b(typos?|readme|docs?|documentation|spelling|grammar|comments?)\b",
            Category::Docs,
        ),
        (
            r"\b(ci|workflows?|pipelines?|github actions?)\b",
            Category::Ci,
        ),
        (
            r"\b(dependency|dependencies|deps|lock ?file)\b",
            Category::Deps,
        ),
        (
            r"\b(lint|linting|format|formatting|prettier|rustfmt|gofmt|whitespace)\b",
            Category::Style,
        ),
        (
            r"\b(refactor|refactoring|cleanup|clean up|tidy|simplify|rename)\b",
            Category::Refactor,
        ),
        (r"\b(tests?|testing|coverage)\b", Category::Test),
        (r"\b(release|publish|deploy)\b", Category::Release),
        (r"\b(fix|fixes|fixed|bug|bugfix|hotfix)\b", Category::Fix),
        (
            r"\b(add|adds|implement|support|introduce|new)\b",
            Category::Feat,
        ),
    ];
    table
        .iter()
        .map(|(re, c)| (Regex::new(&format!("(?i){re}")).expect("regex"), *c))
        .collect()
});

static RELEASE_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(release|releasing|publish|publishing|deploy|deployment|trusted publish\w*|provenance|attestations?)\b")
        .expect("regex")
});

static SKIP_CI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\[(skip[ -]ci|ci[ -]skip|no[ -]ci|skip[ -]actions|actions[ -]skip)\]|skip-checks:\s*true")
        .expect("regex")
});

pub fn infer(meta: &PrMeta) -> Intent {
    let title = meta.title.trim();
    let text = format!("{title}\n{}", meta.body);
    let release_related = RELEASE_WORDS.is_match(&text);
    let skip_ci = SKIP_CI.is_match(&text);
    let lower_title = title.to_ascii_lowercase();
    let wip = lower_title.starts_with("wip") || lower_title.starts_with("[wip]");

    let (mut category, mut source) = match CONVENTIONAL.captures(title) {
        Some(c) => {
            let ty = c
                .get(1)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            let scope = c
                .get(2)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            (
                conventional_type(&ty, &scope),
                IntentSource::ConventionalCommit,
            )
        }
        None => (Category::Unknown, IntentSource::None),
    };
    if category == Category::Unknown
        && let Some((_, c)) = KEYWORDS.iter().find(|(re, _)| re.is_match(title))
    {
        category = *c;
        source = IntentSource::Keyword;
    }
    let author = meta.author.to_ascii_lowercase();
    if matches!(
        category,
        Category::Unknown | Category::Chore | Category::Build
    ) && (author.starts_with("dependabot") || author.starts_with("renovate"))
    {
        category = Category::Deps;
        source = IntentSource::BotAuthor;
    }
    Intent {
        category,
        source,
        release_related,
        skip_ci,
        wip,
    }
}

fn conventional_type(ty: &str, scope: &str) -> Category {
    let deps_scope = matches!(
        scope,
        "deps" | "dependencies" | "deps-dev" | "dev-deps" | "lockfile"
    );
    match ty {
        "docs" | "doc" => Category::Docs,
        "style" | "lint" | "format" | "fmt" => Category::Style,
        "refactor" | "cleanup" => Category::Refactor,
        "test" | "tests" => Category::Test,
        "deps" | "dep" => Category::Deps,
        "chore" | "build" if deps_scope => Category::Deps,
        "ci" => Category::Ci,
        "build" => Category::Build,
        "chore" => Category::Chore,
        "release" => Category::Release,
        "perf" => Category::Perf,
        "revert" => Category::Revert,
        "feat" | "feature" => Category::Feat,
        "fix" | "bugfix" | "hotfix" | "security" => Category::Fix,
        _ => Category::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(title: &str) -> Category {
        infer(&PrMeta {
            title: title.into(),
            ..Default::default()
        })
        .category
    }

    #[test]
    fn categories() {
        assert_eq!(cat("ci: probe acceptance matrix"), Category::Ci);
        assert_eq!(cat("docs: add link check workflow"), Category::Docs);
        assert_eq!(cat("chore(deps): lock file maintenance"), Category::Deps);
        assert_eq!(cat("build(deps): bump x from 1 to 2"), Category::Deps);
        assert_eq!(cat("[skip-ci] Fix typo"), Category::Docs);
        assert_eq!(cat("Refactoring and cleanup"), Category::Refactor);
        assert_eq!(cat("Add Github Actions Security workflow"), Category::Ci);
        assert_eq!(cat("feat(api)!: new endpoint"), Category::Feat);
        assert_eq!(
            cat("Bump actions/checkout from 4.1.0 to 4.2.0"),
            Category::Deps
        );
        assert_eq!(cat("Update Go to v1.25 (#12)"), Category::Deps);
        assert_eq!(
            cat("Update e2e tests to use scaffolding containers (#4548)"),
            Category::Test
        );
        assert_eq!(cat("Implement retries"), Category::Feat);
        assert_eq!(
            cat("Add GitHub Action based testing for MacOS"),
            Category::Ci
        );
        assert_eq!(
            cat("Run reusable dependency review workflow from main"),
            Category::Ci
        );
        assert_eq!(cat("Refactor KMS E2E tests"), Category::Refactor);
    }

    #[test]
    fn flags() {
        let i = infer(&PrMeta {
            title: "ci: temporary envprobe (next.config) [skip ci]".into(),
            ..Default::default()
        });
        assert!(i.skip_ci);
        let i = infer(&PrMeta {
            title: "ci: switch PyPI publish to trusted publishing".into(),
            ..Default::default()
        });
        assert!(i.release_related);
        let i = infer(&PrMeta {
            title: "Update stuff".into(),
            author: "renovate[bot]".into(),
            ..Default::default()
        });
        assert_eq!(i.category, Category::Deps);
    }
}
