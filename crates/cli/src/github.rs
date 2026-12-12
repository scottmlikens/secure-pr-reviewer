//! GitHub Actions integration: reading the pull request from the event payload, and
//! reporting through annotations and the job summary.
//!
//! Everything in a finding can be attacker-controlled (file names, evidence, dependency
//! names), so output is escaped for each sink: workflow-command escaping for
//! annotations, Markdown/HTML escaping for the summary, and the human-readable log is
//! printed with workflow commands disabled.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use pr_intent_core::finding::Severity;
use pr_intent_core::{Options, Report, Verdict, report};
use serde_json::Value;

/// The parts of a `pull_request` / `pull_request_target` event that the scan uses.
pub struct PullRequest {
    pub title: String,
    pub body: String,
    pub author: String,
    pub head_ref: String,
    pub base_sha: String,
    pub head_sha: String,
}

impl PullRequest {
    pub fn load(path: &Path) -> Result<PullRequest> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let v: Value = serde_json::from_str(&text).context("parsing the GitHub event payload")?;
        let Some(pr) = v.get("pull_request") else {
            bail!(
                "the event has no pull_request (run pr-intent on pull_request or pull_request_target)"
            );
        };
        let s = |ptr: &str| {
            pr.pointer(ptr)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let p = PullRequest {
            title: s("/title"),
            body: s("/body"),
            author: s("/user/login"),
            head_ref: s("/head/ref"),
            base_sha: s("/base/sha"),
            head_sha: s("/head/sha"),
        };
        for sha in [&p.base_sha, &p.head_sha] {
            if !(sha.len() == 40 || sha.len() == 64) || !sha.chars().all(|c| c.is_ascii_hexdigit())
            {
                bail!("the event payload has no valid base/head commit");
            }
        }
        Ok(p)
    }
}

/// Escape message data for a workflow command.
fn cmd_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Escape a workflow command property value.
fn cmd_prop(s: &str) -> String {
    cmd_data(s).replace(':', "%3A").replace(',', "%2C")
}

/// Escape text for Markdown and inline HTML.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in report::sanitize(s).chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '!' | '|'
            | '~' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A random token for `::stop-commands::`.
fn stop_token() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut f, &mut buf);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut t = format!("pr-intent-{nanos:x}-");
    for b in buf {
        let _ = write!(t, "{b:02x}");
    }
    t
}

pub fn emit(r: &Report, opts: &Options) -> Result<()> {
    let stdout = std::io::stdout();
    let mut o = stdout.lock();

    for f in &r.findings {
        let level = if f.severity >= opts.fail_on {
            "error"
        } else if f.severity >= opts.warn_on {
            "warning"
        } else {
            "notice"
        };
        let mut props = Vec::new();
        // Pseudo-files such as "(PR title)" are not paths in the repository.
        if !f.file.starts_with('(') {
            props.push(format!("file={}", cmd_prop(&f.file)));
            if let Some(l) = f.line {
                props.push(format!("line={l}"));
            }
        }
        props.push(format!(
            "title={}",
            cmd_prop(&format!(
                "pr-intent {} {}: {}",
                f.severity.as_str(),
                f.rule,
                f.title
            ))
        ));
        let mut msg = f.title.clone();
        if !f.evidence.is_empty() {
            msg.push_str("\n> ");
            msg.push_str(&f.evidence);
        }
        for reason in &f.reasons {
            msg.push_str("\n- ");
            msg.push_str(reason);
        }
        writeln!(
            o,
            "::{level} {}::{}",
            props.join(","),
            cmd_data(&report::sanitize_keep_newlines(&msg))
        )?;
    }

    // The full report for the log, with workflow commands disabled so nothing in it can
    // be interpreted by the runner.
    let token = stop_token();
    writeln!(o, "::stop-commands::{token}")?;
    write!(o, "{}", report::render_text(r))?;
    writeln!(o, "::{token}::")?;

    if let Ok(path) = std::env::var("GITHUB_STEP_SUMMARY")
        && !path.is_empty()
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .with_context(|| format!("opening {path}"))?;
        f.write_all(summary(r, opts).as_bytes())
            .context("writing the job summary")?;
    }
    Ok(())
}

fn sev_icon(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "🔴 critical",
        Severity::High => "🟠 high",
        Severity::Medium => "🟡 medium",
        Severity::Low => "🔵 low",
        Severity::Info => "⚪ info",
    }
}

/// The Markdown job summary.
pub fn summary(r: &Report, opts: &Options) -> String {
    let mut s = String::new();
    let verdict = match r.verdict {
        Verdict::Fail => "❌ FAIL",
        Verdict::Warn => "⚠️ WARN",
        Verdict::Pass => "✅ PASS",
    };
    let _ = writeln!(s, "## pr-intent: {verdict}\n");
    let _ = writeln!(
        s,
        "**Claims:** `{}` · **Fails at:** {} · pr-intent {}\n",
        r.intent.category.as_str(),
        opts.fail_on.as_str(),
        r.version
    );
    if !r.capabilities.is_empty() {
        let _ = writeln!(s, "**What this change adds**\n");
        for c in &r.capabilities {
            let files: Vec<String> = c
                .files
                .iter()
                .take(5)
                .map(|f| format!("`{}`", md(f).replace('`', "'")))
                .collect();
            let more = if c.files.len() > 5 {
                format!(" and {} more", c.files.len() - 5)
            } else {
                String::new()
            };
            let when = if c.when.is_empty() {
                String::new()
            } else {
                format!(" ({})", c.when.join(", "))
            };
            let _ = writeln!(
                s,
                "- {} in {}{more}{when}, up to {}",
                c.description,
                files.join(", "),
                c.max_severity.as_str()
            );
        }
        let _ = writeln!(s);
    }
    if r.findings.is_empty() {
        let _ = writeln!(s, "No new security-relevant capabilities found.\n");
    } else {
        let _ = writeln!(
            s,
            "| Severity | Rule | Finding | Where |\n|---|---|---|---|"
        );
        for f in &r.findings {
            let place = match f.line {
                Some(l) => format!("{}:{l}", f.file),
                None => f.file.clone(),
            };
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} |",
                sev_icon(f.severity),
                f.rule,
                md(&f.title),
                md(&place)
            );
        }
        let _ = writeln!(s, "\n<details><summary>Evidence and reasons</summary>\n");
        for f in &r.findings {
            let _ = writeln!(
                s,
                "**{} · {}** {}\n",
                f.rule,
                f.severity.as_str(),
                md(&f.title)
            );
            if !f.evidence.is_empty() {
                let _ = writeln!(s, "> {}\n", md(&f.evidence));
            }
            for reason in &f.reasons {
                let _ = writeln!(s, "- {}", md(reason));
            }
            let _ = writeln!(s);
        }
        let _ = writeln!(s, "</details>\n");
    }
    for n in &r.notes {
        let _ = writeln!(s, "_{}_\n", md(n));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_commands_cannot_be_injected() {
        let evil = "x\n::set-env name=A::1\r%0A";
        assert_eq!(cmd_data(evil), "x%0A::set-env name=A::1%0D%250A");
        assert_eq!(cmd_prop("a:b,c"), "a%3Ab%2Cc");
    }

    #[test]
    fn markdown_is_escaped() {
        assert_eq!(
            md("<img src=x onerror=1> [a](http://x) `c`"),
            "&lt;img src=x onerror=1&gt; \\[a\\]\\(http://x\\) \\`c\\`"
        );
    }

    #[test]
    fn stop_tokens_differ() {
        assert_ne!(stop_token(), stop_token());
    }
}
