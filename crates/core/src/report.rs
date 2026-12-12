//! Human-readable rendering. Everything that came from the PR (title, evidence) is
//! attacker-controlled, so it is sanitized: no terminal escape sequences, no invisible
//! or direction-changing characters.

use std::fmt::Write as _;

use crate::engine::{Report, Verdict};
use crate::finding::Severity;

/// Make untrusted text safe to print on one line: control (including line feeds),
/// zero-width and bidi characters are shown as visible `\u{…}` escapes instead of being
/// interpreted. A raw line feed would let a crafted file name start a new output line,
/// which CI systems may read as a command.
pub fn sanitize(s: &str) -> String {
    sanitize_impl(s, false)
}

/// Like [`sanitize`], but keeps line feeds (for multi-line messages that the caller
/// escapes itself).
pub fn sanitize_keep_newlines(s: &str) -> String {
    sanitize_impl(s, true)
}

fn sanitize_impl(s: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if keep_newlines && c == '\n' {
            out.push(c);
            continue;
        }
        let invisible = matches!(c as u32,
            0x00..=0x08 | 0x0A..=0x1F | 0x7F..=0x9F
            | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
            | 0xFE00..=0xFE0F | 0xE0000..=0xE007F | 0xE0100..=0xE01EF
            | 0x180E | 0x115F | 0x1160 | 0x3164 | 0xFFA0 | 0x00AD);
        if invisible {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

fn sev_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

pub fn render_text(r: &Report) -> String {
    let mut o = String::new();
    let verdict = match r.verdict {
        Verdict::Fail => "FAIL",
        Verdict::Warn => "WARN",
        Verdict::Pass => "PASS",
    };
    let highest = r
        .max_severity
        .map(|s| format!(" (highest: {})", s.as_str()))
        .unwrap_or_default();
    let _ = writeln!(o, "{} {}  ·  {verdict}{highest}", r.tool, r.version);
    let _ = writeln!(o);
    let _ = writeln!(o, "PR       {}", sanitize(&r.pr.title));
    let source = match r.intent.source {
        crate::intent::IntentSource::ConventionalCommit => "conventional-commit prefix",
        crate::intent::IntentSource::Keyword => "title keywords",
        crate::intent::IntentSource::BotAuthor => "bot author",
        crate::intent::IntentSource::None => "no recognizable claim",
    };
    let mut flags = Vec::new();
    if r.intent.skip_ci {
        flags.push("asks to skip CI");
    }
    if r.intent.release_related {
        flags.push("mentions releasing/publishing");
    }
    let flags = if flags.is_empty() {
        String::new()
    } else {
        format!("; {}", flags.join(", "))
    };
    let _ = writeln!(
        o,
        "Claims   {} (from {source}{flags})",
        r.intent.category.as_str()
    );
    let analyzed = r.files.iter().filter(|f| f.analyzed).count();
    let _ = writeln!(
        o,
        "Files    {} changed, {} analyzed",
        r.files.len(),
        analyzed
    );
    for f in &r.files {
        let _ = writeln!(
            o,
            "         {} {} ({}){}",
            match f.status {
                crate::changeset::ChangeStatus::Added => "+",
                crate::changeset::ChangeStatus::Deleted => "-",
                _ => "~",
            },
            sanitize(&f.path),
            f.role.as_str(),
            if f.analyzed { "" } else { " — not analyzed" }
        );
    }
    if !r.capabilities.is_empty() {
        let mut first = true;
        for c in &r.capabilities {
            let files: Vec<String> = c.files.iter().take(3).map(|f| sanitize(f)).collect();
            let more = if c.files.len() > 3 {
                format!(" +{} more", c.files.len() - 3)
            } else {
                String::new()
            };
            let when = if c.when.is_empty() {
                String::new()
            } else {
                format!(" [{}]", c.when.join(", "))
            };
            let _ = writeln!(
                o,
                "{}{} in {}{more}{when}",
                if first { "Adds     " } else { "         " },
                c.description,
                files.join(", ")
            );
            first = false;
        }
    }
    let _ = writeln!(o);

    if r.findings.is_empty() {
        let _ = writeln!(o, "No new security-relevant capabilities found.");
    }
    for f in &r.findings {
        let _ = writeln!(
            o,
            "{:<9} {:<4} {}",
            sev_label(f.severity),
            f.rule,
            sanitize(&f.title)
        );
        let loc = match f.line {
            Some(l) => format!("{}:{l}", f.file),
            None => f.file.clone(),
        };
        let ctx = f
            .context
            .as_ref()
            .map(|c| format!("  [{}]", sanitize(c)))
            .unwrap_or_default();
        let _ = writeln!(o, "               {}{ctx}", sanitize(&loc));
        if !f.evidence.is_empty() {
            let _ = writeln!(o, "               > {}", sanitize(&f.evidence));
        }
        for reason in &f.reasons {
            let _ = writeln!(o, "               - {}", sanitize(reason));
        }
        let _ = writeln!(o);
    }

    let count = |s: Severity| r.findings.iter().filter(|f| f.severity == s).count();
    let parts: Vec<String> = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ]
    .iter()
    .filter(|s| count(**s) > 0)
    .map(|s| format!("{} {}", count(*s), s.as_str()))
    .collect();
    if !parts.is_empty() {
        let _ = writeln!(o, "{} finding(s): {}", r.findings.len(), parts.join(", "));
    }
    for n in &r.notes {
        let _ = writeln!(o, "Note: {n}");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_escapes_and_bidi() {
        assert_eq!(sanitize("a\x1b[31mb"), "a\\u{1b}[31mb");
        assert_eq!(sanitize("x\u{202e}y"), "x\\u{202e}y");
        assert_eq!(sanitize("plain"), "plain");
        assert_eq!(sanitize("a\n::error::x"), "a\\u{a}::error::x");
        assert_eq!(sanitize_keep_newlines("a\nb\rc"), "a\nb\\u{d}c");
    }
}
