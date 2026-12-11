//! Runs every fixture under `corpus/` and checks it against its `expected.json`.

use std::path::PathBuf;

use pr_intent_core::corpus::{find_fixtures, run_fixture};

#[test]
fn corpus_matches_expectations() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
    let fixtures = find_fixtures(&root).expect("corpus directory");
    assert!(
        fixtures.len() >= 15,
        "expected at least 15 fixtures, found {}",
        fixtures.len()
    );

    let mut failures = Vec::new();
    for dir in &fixtures {
        let res = run_fixture(dir, &root).expect("fixture loads");
        if !res.ok() {
            failures.push(format!(
                "{}:\n  - {}",
                res.name,
                res.problems.join("\n  - ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "corpus regressions:\n{}",
        failures.join("\n")
    );
}
