//! Findings, severities and the capability vocabulary shared by every analyzer.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// One step more severe (saturating at critical).
    pub fn bump(self) -> Self {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            Severity::High | Severity::Critical => Severity::Critical,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

/// What a change newly lets code do. Findings are about capabilities, not code style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Capability {
    NetEgress,
    NetUpload,
    ProcExec,
    EnvReadBulk,
    SecretCtx,
    OidcMint,
    CredFileRead,
    DecodeExec,
    DynEval,
    Obfuscation,
    CiPermission,
    CiTrigger,
    CiRunner,
    CiDependency,
    SecurityControlWeakened,
    PolicyChange,
    /// Code that runs without being called: install/build/test hooks, IDE tasks, git hooks.
    ImplicitExecHook,
    /// Where dependencies come from: registries, git/URL sources, lockfile hosts and hashes.
    DepSource,
    /// Compiled or opaque binary content.
    BinaryBlob,
    /// Text addressed to AI reviewers or agents.
    AiDirectedText,
    /// The change does more than its title claims.
    OutOfScope,
    Unanalyzed,
}

impl Capability {
    /// Short human description used in capability summaries.
    pub fn describe(self) -> &'static str {
        match self {
            Capability::NetEgress => "network access",
            Capability::NetUpload => "network upload",
            Capability::ProcExec => "process execution",
            Capability::EnvReadBulk => "reads the whole environment",
            Capability::SecretCtx => "secrets",
            Capability::OidcMint => "identity tokens",
            Capability::CredFileRead => "credential files",
            Capability::DecodeExec => "decode-and-execute",
            Capability::DynEval => "dynamic code evaluation",
            Capability::Obfuscation => "obfuscation or hidden text",
            Capability::CiPermission => "CI permissions",
            Capability::CiTrigger => "CI triggers",
            Capability::CiRunner => "CI runners",
            Capability::CiDependency => "CI dependencies",
            Capability::SecurityControlWeakened => "weakened security controls",
            Capability::PolicyChange => "scanner policy",
            Capability::ImplicitExecHook => "implicitly executed hooks",
            Capability::DepSource => "dependency sources",
            Capability::BinaryBlob => "binary content",
            Capability::AiDirectedText => "text aimed at AI reviewers",
            Capability::OutOfScope => "changes outside the claimed scope",
            Capability::Unanalyzed => "content that could not be analyzed",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable rule identifier, e.g. `W1`, `S5`, `X1`.
    pub rule: &'static str,
    pub title: String,
    pub severity: Severity,
    pub capability: Capability,
    pub file: String,
    /// 1-based line in the head version of the file, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Job / step the finding belongs to, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// When the code runs: `ci`, `install`, `build`, `test`, `ide`, `git-hook`, `agent`
    /// or `runtime`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub when: Option<&'static str>,
    /// The offending text, trimmed to a single line.
    pub evidence: String,
    /// Why the severity is what it is (modifiers that were applied).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    /// Identity used to subtract base-branch findings from head-branch findings.
    /// Independent of line numbers so that moved code does not re-alert.
    #[serde(skip)]
    pub key: String,
}

impl Finding {
    pub fn new(
        rule: &'static str,
        severity: Severity,
        capability: Capability,
        file: &str,
        title: impl Into<String>,
    ) -> Self {
        Finding {
            rule,
            title: title.into(),
            severity,
            capability,
            file: file.to_string(),
            line: None,
            context: None,
            when: None,
            evidence: String::new(),
            reasons: Vec::new(),
            key: String::new(),
        }
    }

    pub fn line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    pub fn context(mut self, ctx: impl Into<String>) -> Self {
        let ctx = ctx.into();
        if !ctx.is_empty() {
            self.context = Some(ctx);
        }
        self
    }

    pub fn evidence(mut self, ev: &str) -> Self {
        self.evidence = one_line(ev, 200);
        self
    }

    pub fn because(mut self, reason: impl Into<String>) -> Self {
        self.reasons.push(reason.into());
        self
    }

    /// Sets the diff key. Callers pass the parts that identify the finding semantically.
    pub fn key(mut self, parts: &[&str]) -> Self {
        let mut k = format!("{}|{}", self.rule, self.file);
        for p in parts {
            k.push('|');
            k.push_str(&normalize_ws(p));
        }
        self.key = k;
        self
    }

    pub fn raise(&mut self, to: Severity, reason: impl Into<String>) {
        if to > self.severity {
            self.severity = to;
            self.reasons.push(reason.into());
        }
    }

    pub fn cap(&mut self, to: Severity, reason: impl Into<String>) {
        if to < self.severity {
            self.severity = to;
            self.reasons.push(reason.into());
        }
    }
}

/// Collapse all whitespace runs to single spaces and trim.
pub fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Render text on one line, truncated to `max` characters.
pub fn one_line(s: &str, max: usize) -> String {
    let flat = normalize_ws(s);
    if flat.chars().count() <= max {
        flat
    } else {
        let mut out: String = flat.chars().take(max).collect();
        out.push('…');
        out
    }
}
