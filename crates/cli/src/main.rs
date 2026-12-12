use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use pr_intent_core::changeset::{self, PrMeta};
use pr_intent_core::finding::Severity;
use pr_intent_core::{Options, Report, Verdict, corpus, report};

mod ai;
mod github;

/// Exit codes: 0 = pass/warn, 1 = fail (findings at or above --fail-on), 2 = error.
#[derive(Parser)]
#[command(
    name = "pr-intent",
    version,
    about = "Does this pull request do what it says, and nothing more?"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan the changes between two revisions of a local git repository (base...head).
    Scan {
        /// Base revision (e.g. origin/main). Defaults to the PR base with --github-event.
        #[arg(long, required_unless_present = "github_event")]
        base: Option<String>,
        /// Head revision. Defaults to the PR head with --github-event, otherwise HEAD.
        #[arg(long)]
        head: Option<String>,
        /// Read the PR title, body, author, branch and base/head commits from a GitHub
        /// event payload (`$GITHUB_EVENT_PATH`). Explicit flags take precedence.
        #[arg(long, value_name = "PATH")]
        github_event: Option<PathBuf>,
        /// Path to the repository.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// PR title (defaults to the head commit subject).
        #[arg(long)]
        title: Option<String>,
        /// PR body.
        #[arg(long)]
        body: Option<String>,
        /// PR author (defaults to the head commit author email).
        #[arg(long)]
        author: Option<String>,
        /// PR head branch name (checked for shell syntax).
        #[arg(long)]
        head_ref: Option<String>,
        /// Also write a Markdown PR comment (with a marker for updating it) to this file.
        #[arg(long, value_name = "PATH")]
        comment_file: Option<PathBuf>,
        #[command(flatten)]
        llm: ai::Args,
        #[command(flatten)]
        out: OutputArgs,
    },
    /// Scan a corpus fixture directory (pr.json + base/ + head/).
    Fixture {
        dir: PathBuf,
        #[command(flatten)]
        llm: ai::Args,
        #[command(flatten)]
        out: OutputArgs,
    },
    /// Run every fixture under a corpus directory and compare with expected.json.
    Corpus {
        #[arg(default_value = "corpus")]
        dir: PathBuf,
        /// Print the full report for failing fixtures.
        #[arg(long, short)]
        verbose: bool,
    },
}

#[derive(clap::Args)]
struct OutputArgs {
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Fail when a finding reaches this severity.
    #[arg(long, default_value = "high", value_parser = parse_severity)]
    fail_on: Severity,
    /// Include informational findings.
    #[arg(long)]
    show_info: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    /// GitHub Actions: annotations, a job summary (`$GITHUB_STEP_SUMMARY`), and the text
    /// report printed with workflow commands disabled.
    Github,
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s)
        .ok_or_else(|| format!("unknown severity {s:?} (info, low, medium, high, critical)"))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pr-intent: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Scan {
            base,
            head,
            github_event,
            repo,
            title,
            body,
            author,
            head_ref,
            comment_file,
            llm,
            out,
        } => {
            let event = match &github_event {
                Some(p) => Some(github::PullRequest::load(p)?),
                None => None,
            };
            let ev = |f: fn(&github::PullRequest) -> &str| {
                event.as_ref().map(|e| f(e).to_string()).unwrap_or_default()
            };
            let meta = PrMeta {
                title: title.unwrap_or_else(|| ev(|e| &e.title)),
                body: body.unwrap_or_else(|| ev(|e| &e.body)),
                author: author.unwrap_or_else(|| ev(|e| &e.author)),
                head_ref: head_ref.unwrap_or_else(|| ev(|e| &e.head_ref)),
                ..Default::default()
            };
            let base = base
                .or_else(|| event.as_ref().map(|e| e.base_sha.clone()))
                .context("no base revision")?;
            let head = head
                .or_else(|| event.as_ref().map(|e| e.head_sha.clone()))
                .unwrap_or_else(|| "HEAD".into());
            let cs = changeset::load_git(&repo, &base, &head, meta)?;
            let mut report = pr_intent_core::analyze(&cs, &options(&out));
            ai::review(&cs, &mut report, &options(&out), &llm)?;
            if let Some(path) = &comment_file {
                let sha = event.as_ref().map(|e| e.head_sha.as_str());
                std::fs::write(path, github::comment(&report, &options(&out), sha))
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            emit(&report, &out)
        }
        Command::Fixture { dir, llm, out } => {
            let cs = changeset::load_fixture(&dir)?;
            let mut report = pr_intent_core::analyze(&cs, &options(&out));
            ai::review(&cs, &mut report, &options(&out), &llm)?;
            emit(&report, &out)
        }
        Command::Corpus { dir, verbose } => run_corpus(&dir, verbose),
    }
}

fn options(out: &OutputArgs) -> Options {
    let mut o = Options {
        fail_on: out.fail_on,
        include_info: out.show_info,
        ..Default::default()
    };
    if o.warn_on > o.fail_on {
        o.warn_on = o.fail_on;
    }
    o
}

fn emit(r: &Report, out: &OutputArgs) -> Result<ExitCode> {
    match out.format {
        Format::Text => print!("{}", report::render_text(r)),
        Format::Json => println!(
            "{}",
            serde_json::to_string_pretty(r).context("serializing report")?
        ),
        Format::Github => github::emit(r, &options(out))?,
    }
    Ok(if r.verdict == Verdict::Fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn run_corpus(dir: &std::path::Path, verbose: bool) -> Result<ExitCode> {
    let fixtures = corpus::find_fixtures(dir)?;
    if fixtures.is_empty() {
        bail!(
            "no fixtures (directories with expected.json) under {}",
            dir.display()
        );
    }
    let mut failed = 0;
    for fx in &fixtures {
        let res = corpus::run_fixture(fx, dir)?;
        let status = if res.ok() { "ok  " } else { "FAIL" };
        println!("{status} {:<48} {}", res.name, res.report.verdict.as_str());
        if !res.ok() {
            failed += 1;
            for p in &res.problems {
                println!("       - {p}");
            }
            if verbose {
                println!("{}", report::render_text(&res.report));
            }
        }
    }
    println!("\n{} fixture(s), {} failed", fixtures.len(), failed);
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}
