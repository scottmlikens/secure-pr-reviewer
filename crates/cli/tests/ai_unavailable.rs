//! An AI review that cannot run where it was asked for (a run GitHub gives no secrets)
//! is noted, not raised.

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn scan(fixture: &str, args: &[&str]) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(fixture);
    let out = Command::new(env!("CARGO_BIN_EXE_pr-intent"))
        .arg("fixture")
        .arg(&dir)
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("pr-intent runs");
    serde_json::from_slice(&out.stdout).expect("JSON report")
}

fn rules(report: &Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["rule"].as_str())
        .collect()
}

/// The report leaves out an empty list of notes.
fn notes(report: &Value) -> Vec<&str> {
    report["notes"]
        .as_array()
        .map(|n| n.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

#[test]
fn a_review_that_cannot_run_here_is_a_note() {
    let fixture = "malicious/ci-calls-loader-script";
    let why = "this pull request comes from a fork";
    let skipped = scan(fixture, &["--llm-unavailable", why]);
    let rules_only = scan(fixture, &[]);
    assert!(!rules(&skipped).contains(&"A0"), "{skipped}");
    assert_eq!(rules(&skipped), rules(&rules_only));
    assert_eq!(skipped["verdict"], rules_only["verdict"]);
    assert_eq!(notes(&skipped), [format!("AI review skipped: {why}")]);
    assert!(notes(&rules_only).is_empty(), "{rules_only}");
}

#[test]
fn the_reason_is_noted_only_when_a_review_was_needed() {
    let report = scan("benign/docs-typo", &["--llm-unavailable", "no secrets"]);
    assert_eq!(
        notes(&report),
        ["AI review skipped: nothing in this change needs it"]
    );
}

#[test]
fn an_adapter_that_fails_is_still_raised() {
    let report = scan(
        "malicious/ci-calls-loader-script",
        &["--llm-command", "/bin/false", "--llm-unavailable", "unused"],
    );
    assert!(rules(&report).contains(&"A0"), "{report}");
}
