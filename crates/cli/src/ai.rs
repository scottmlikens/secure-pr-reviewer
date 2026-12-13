//! Runs the optional AI review through an adapter command.
//!
//! pr-intent itself makes no network calls. For each excerpt it starts the adapter,
//! writes `{"system": …, "user": …}` as JSON to its stdin, and reads the model's answer
//! from its stdout. Adapters for Copilot, Anthropic and OpenAI live in `action/llm/`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::ValueEnum;
use pr_intent_core::changeset::ChangeSet;
use pr_intent_core::llm::{self, Chunk, Outcome};
use pr_intent_core::{Options, Report};

#[derive(Clone, Copy, ValueEnum, PartialEq)]
pub enum Mode {
    /// Only for PRs that touch code that runs automatically, change code under a
    /// no-new-behavior claim, or already have rule findings.
    Auto,
    /// Every PR with reviewable code changes.
    Always,
}

#[derive(clap::Args)]
pub struct Args {
    /// Adapter program for the AI review. It reads a JSON prompt on stdin and prints the
    /// model's answer. Without it there is no AI review.
    #[arg(long, value_name = "PROGRAM")]
    pub llm_command: Option<PathBuf>,
    /// The AI review was asked for but cannot run in this environment, for this reason.
    /// When the change needs a review, the report notes that it was skipped and why;
    /// nothing is raised. Ignored with --llm-command.
    #[arg(long, value_name = "REASON")]
    pub llm_unavailable: Option<String>,
    #[arg(long, value_enum, default_value_t = Mode::Auto)]
    pub llm_mode: Mode,
    /// At most this many excerpts per PR (highest-risk files first).
    #[arg(long, default_value_t = 8)]
    pub llm_max_chunks: usize,
    /// Largest excerpt sent in one call, in characters. Small local models with a 4k-token
    /// context need about 8000.
    #[arg(long, default_value_t = llm::MAX_CHUNK_CHARS)]
    pub llm_excerpt_chars: usize,
    /// Seconds to wait for each adapter call.
    #[arg(long, default_value_t = 120)]
    pub llm_timeout: u64,
}

/// Largest answer accepted from an adapter.
const MAX_ANSWER_BYTES: usize = 256 * 1024;

pub fn review(cs: &ChangeSet, report: &mut Report, opts: &Options, args: &Args) -> Result<()> {
    if args.llm_command.is_none() && args.llm_unavailable.is_none() {
        return Ok(());
    }
    let reason = match (llm::should_review(cs, report), args.llm_mode) {
        (Some(r), _) => r,
        (None, Mode::Always) => "requested for every PR".into(),
        (None, Mode::Auto) => {
            report
                .notes
                .push("AI review skipped: nothing in this change needs it".into());
            return Ok(());
        }
    };
    let (chunks, total) = llm::plan(cs, report, args.llm_max_chunks, args.llm_excerpt_chars);
    if chunks.is_empty() {
        report
            .notes
            .push("AI review skipped: no reviewable code changes".into());
        return Ok(());
    }
    let Some(program) = &args.llm_command else {
        // Known before the scan, and true of every pull request like this one (a run
        // that GitHub gives no secrets): a note. An adapter that fails is raised (A0).
        let why = args.llm_unavailable.as_deref().unwrap_or_default();
        report.notes.push(format!("AI review skipped: {why}"));
        return Ok(());
    };
    eprintln!(
        "pr-intent: AI review of {} excerpt(s) because {reason}",
        chunks.len()
    );
    let timeout = Duration::from_secs(args.llm_timeout);
    let results: Vec<(Chunk, Outcome)> = chunks
        .into_iter()
        .map(|chunk| {
            let outcome = judge(program, &chunk, timeout);
            (chunk, outcome)
        })
        .collect();
    let policy = match pr_intent_core::policy::Policy::from_changeset(cs) {
        Some(Ok(p)) => Some(p),
        _ => None, // a missing or broken policy was already reported by the scan
    };
    llm::merge(report, &results, total, opts, policy.as_ref());
    Ok(())
}

/// One excerpt: ask, validate, retry once, then give up as "unavailable".
fn judge(program: &Path, chunk: &Chunk, timeout: Duration) -> Outcome {
    let mut last = String::new();
    for _ in 0..2 {
        let prompt = llm::prompt(chunk, &nonce());
        match ask(program, &prompt, timeout)
            .and_then(|a| llm::parse(&a).map_err(anyhow::Error::msg))
        {
            Ok(j) => return Outcome::Judged(j),
            Err(e) => last = format!("{e:#}"),
        }
    }
    eprintln!("pr-intent: AI review of {} failed: {last}", chunk.id);
    Outcome::Unavailable(last.chars().take(200).collect())
}

fn ask(program: &Path, prompt: &llm::Prompt, timeout: Duration) -> Result<String> {
    let input = serde_json::to_vec(prompt).context("encoding the prompt")?;
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("starting {}", program.display()))?;
    let mut stdin = child.stdin.take().context("adapter stdin")?;
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut stdout = child.stdout.take().context("adapter stdout")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout)
            .take(MAX_ANSWER_BYTES as u64 + 1)
            .read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().context("waiting for the adapter")? {
            break s;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("timed out after {}s", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = writer.join();
    let out = reader.join().unwrap_or_default();
    if !status.success() {
        anyhow::bail!("adapter exited with {status}");
    }
    if out.len() > MAX_ANSWER_BYTES {
        anyhow::bail!("answer larger than {MAX_ANSWER_BYTES} bytes");
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Random delimiter for the untrusted excerpt, so content cannot close it early.
fn nonce() -> String {
    let mut buf = [0u8; 12];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut s = format!("UNTRUSTED-{nanos:08x}-");
    for b in buf {
        s.push_str(&format!("{b:02X}"));
    }
    s
}
