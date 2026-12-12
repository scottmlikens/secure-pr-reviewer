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

/// Escape text for Markdown and inline HTML, and defuse GitHub's text filters: `@name`
/// would notify a user or team, `#123` would cross-reference an issue, and bare URLs
/// would become links. A zero-width space after the trigger character breaks each one
/// without changing what the reader sees.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in report::sanitize(s).chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '+' | '!' | '|' | '~' => {
                out.push('\\');
                out.push(c);
            }
            '@' | '#' => {
                out.push(c);
                out.push('\u{200B}');
            }
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out.replace("://", ":\u{200B}//")
        .replace("www.", "www\u{200B}.")
}

/// Inline code: nothing inside is parsed as Markdown, mentions or links.
fn code_inline(s: &str) -> String {
    let s = report::sanitize(s);
    let longest = longest_backtick_run(&s);
    let fence = "`".repeat(longest + 1);
    let pad = if s.starts_with('`') || s.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{s}{pad}{fence}")
}

/// A fenced code block, with a fence longer than any backtick run in the content.
fn code_block(s: &str) -> String {
    let s = report::sanitize(s);
    let fence = "`".repeat((longest_backtick_run(&s) + 1).max(3));
    format!("{fence}text\n{s}\n{fence}")
}

fn longest_backtick_run(s: &str) -> usize {
    let mut best = 0;
    let mut run = 0;
    for c in s.chars() {
        if c == '`' {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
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

    // Step outputs for workflows that want to branch on the result.
    if let Ok(path) = std::env::var("GITHUB_OUTPUT")
        && !path.is_empty()
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .with_context(|| format!("opening {path}"))?;
        let max = r.max_severity.map(Severity::as_str).unwrap_or("none");
        writeln!(f, "verdict={}\nmax-severity={max}", r.verdict.as_str())
            .context("writing step outputs")?;
    }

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

/// Where the Markdown goes. The PR comment carries a marker that lets the action find
/// and update its own comment, plus the commit it describes and a link to the run.
pub enum Target<'a> {
    Summary,
    Comment { head_sha: Option<&'a str> },
}

/// Hidden first line of the sticky comment; `action/comment.sh` matches it.
pub const COMMENT_MARKER: &str = "<!-- pr-intent:sticky";

/// GitHub rejects comments over 65,536 characters.
const MAX_COMMENT_CHARS: usize = 60_000;

/// The job summary.
pub fn summary(r: &Report, opts: &Options) -> String {
    markdown(r, opts, &Target::Summary)
}

/// The sticky PR comment.
pub fn comment(r: &Report, opts: &Options, head_sha: Option<&str>) -> String {
    markdown(r, opts, &Target::Comment { head_sha })
}

/// The run that produced this report, from the runner's (trusted) environment.
fn run_url() -> Option<String> {
    let server = std::env::var("GITHUB_SERVER_URL").ok()?;
    let repo = std::env::var("GITHUB_REPOSITORY").ok()?;
    let run = std::env::var("GITHUB_RUN_ID").ok()?;
    let ok = server.starts_with("https://")
        && !server.contains(|c: char| c.is_whitespace() || "()<>\"'".contains(c))
        && repo.split('/').count() == 2
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
        && !run.is_empty()
        && run.chars().all(|c| c.is_ascii_digit());
    ok.then(|| format!("{server}/{repo}/actions/runs/{run}"))
}

fn markdown(r: &Report, opts: &Options, target: &Target) -> String {
    let comment = matches!(target, Target::Comment { .. });
    let mut s = String::new();
    if comment {
        let _ = writeln!(s, "{COMMENT_MARKER} verdict={} -->", r.verdict.as_str());
    }
    let verdict = match r.verdict {
        Verdict::Fail => "❌ FAIL",
        Verdict::Warn => "⚠️ WARN",
        Verdict::Pass => "✅ PASS",
    };
    let _ = writeln!(s, "## pr-intent: {verdict}\n");
    let commit = match target {
        Target::Comment {
            head_sha: Some(sha),
        } if sha.chars().all(|c| c.is_ascii_hexdigit()) => {
            format!(" · commit `{}`", &sha[..sha.len().min(12)])
        }
        _ => String::new(),
    };
    let _ = writeln!(
        s,
        "**Claims:** `{}` · **Fails at:** {} · pr-intent {}{commit}\n",
        r.intent.category.as_str(),
        opts.fail_on.as_str(),
        r.version
    );
    if !r.capabilities.is_empty() {
        let _ = writeln!(s, "**What this change adds**\n");
        for c in &r.capabilities {
            let files: Vec<String> = c.files.iter().take(5).map(|f| code_inline(f)).collect();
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
            let row = format!(
                "| {} | {} | {} | {} |\n",
                sev_icon(f.severity),
                f.rule,
                md(&f.title),
                code_inline(&place).replace('|', "\\|")
            );
            if comment && s.len() + row.len() > MAX_COMMENT_CHARS / 2 {
                let _ = writeln!(s, "| | | …more findings in the job summary | |");
                break;
            }
            s.push_str(&row);
        }
        let _ = writeln!(s, "\n<details><summary>Evidence and reasons</summary>\n");
        for (shown, f) in r.findings.iter().enumerate() {
            let mut block = format!(
                "**{} · {}** {}\n\n",
                f.rule,
                f.severity.as_str(),
                md(&f.title)
            );
            if !f.evidence.is_empty() {
                let _ = writeln!(block, "{}\n", code_block(&f.evidence));
            }
            for reason in &f.reasons {
                let _ = writeln!(block, "- {}", md(reason));
            }
            block.push('\n');
            if comment && s.len() + block.len() > MAX_COMMENT_CHARS {
                let _ = writeln!(
                    s,
                    "_{} more finding(s) are in the job summary._\n",
                    r.findings.len() - shown
                );
                break;
            }
            s.push_str(&block);
        }
        let _ = writeln!(s, "</details>\n");
    }
    for n in &r.notes {
        let _ = writeln!(s, "_{}_\n", md(n));
    }
    if comment {
        let run = run_url()
            .map(|u| format!("[Full report]({u}) · "))
            .unwrap_or_default();
        let _ = writeln!(
            s,
            "<sub>{run}This comment is updated on every push. [What is pr-intent?](https://github.com/scottmlikens/secure-pr-reviewer)</sub>"
        );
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
            "&lt;img src=x onerror=1&gt; \\[a\\]\\(http:\u{200B}//x\\) \\`c\\`"
        );
    }

    #[test]
    fn mentions_references_and_links_are_defused() {
        let m = md("@octocat/team fixes #12 see www.evil.example and https://x.example");
        assert!(!m.contains("@o") && !m.contains("#1"), "{m}");
        assert!(!m.contains("www.e") && !m.contains("https://"), "{m}");
        assert_eq!(code_inline("a`b"), "``a`b``");
        assert_eq!(code_block("x ``` y"), "````text\nx ``` y\n````");
    }

    #[test]
    fn comment_has_marker_and_verdict() {
        use pr_intent_core::changeset::{ChangeSet, PrMeta};
        let cs = ChangeSet {
            meta: PrMeta {
                title: "docs: x".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let opts = Options::default();
        let r = pr_intent_core::analyze(&cs, &opts);
        let c = comment(&r, &opts, Some("0123456789abcdef0123456789abcdef01234567"));
        assert!(
            c.starts_with("<!-- pr-intent:sticky verdict=pass -->\n"),
            "{c}"
        );
        assert!(c.contains("commit `0123456789ab`"), "{c}");
        assert!(!summary(&r, &opts).contains(COMMENT_MARKER));
    }

    #[test]
    fn stop_tokens_differ() {
        assert_ne!(stop_token(), stop_token());
    }
}
