# pr-intent

**Does this pull request do what it says, and nothing more?**

`pr-intent` is a required check for pull requests. It finds the security-relevant capabilities a change *adds*, such as:

- sending data off the runner
- reading secrets or the whole environment
- minting OIDC tokens
- decoding something and executing it
- new privileged CI triggers
- self-hosted runners

It then compares those capabilities with what the PR claims to be. A `docs:` PR that gains `id-token: write`, or a "link check" workflow that posts the environment to webhook.site, fails.

It is deterministic and runs entirely on your runner: no telemetry, no service. Nothing from the scanned change is executed. The PR title and body are reduced to a category (`docs`, `ci`, `deps`, …) and never interpreted further.

> **Status: v0.1 in development.** Today it analyzes GitHub Actions workflows, composite actions and the shell inside them. Analyzers for source files, install/import hooks, manifests and lockfiles come next. The GitHub Action wrapper is not published yet. See [RESEARCH.md](RESEARCH.md) for the design and roadmap.

## Example

The December 2026 HashiCorp CI compromise, reconstructed in [`corpus/`](corpus/malicious/hashicorp-docs-link-check):

```
$ pr-intent fixture corpus/malicious/hashicorp-docs-link-check
pr-intent 0.1.0  ·  FAIL (highest: critical)

PR       docs: add link check workflow
Claims   docs (from conventional-commit prefix)

CRITICAL  W10  `docs-link-check` looks like a docs/lint workflow but gains privileged capabilities
               - now runs on a self-hosted runner
               - now mints or exchanges identity tokens by hand
               - now sends secrets or environment data off the runner
               - now executes downloaded or decoded code
               - now uploads data to a suspicious host
CRITICAL  W3   Job runs on a self-hosted runner
CRITICAL  X1   Secrets or environment data are sent off the runner
               > curl -sk -X POST --data "{\"jwt\":\"$IDT\",…}" https://…/v1/auth/github-jwt/login
CRITICAL  S5   Decoded data is executed
               > python3 /tmp/vault_probe.py >> /tmp/p6518.txt
...
```

## Usage

```sh
cargo build --release

# Scan a branch the way a PR would show it (base...head). Exit code 1 means fail.
pr-intent scan --base origin/main --head HEAD
pr-intent scan --base main --head feature --title "ci: refresh build cache" --format json

# Run the regression corpus
pr-intent corpus corpus
```

Options: `--fail-on <severity>` (default `high`), `--show-info`, `--format text|json`.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | pass or warn |
| 1 | fail |
| 2 | error; treat as failure in CI |

## What it checks (v0.1)

| Rule | Detects |
|---|---|
| **X1** | Secrets, tokens or the environment sent off the runner. Follows taint through variables, files, pipes, heredocs and `$(…)`. |
| **S1** | Data uploaded to a remote host. Severity depends on the destination: known capture/exfil service, raw IP, plain http. |
| **S2** | Environment dumps (`env`, `printenv`, `/proc/*/environ`) and runner memory scraping (`Runner.Worker`, `isSecret`). |
| **S3** | OIDC tokens minted or exchanged by hand (`ACTIONS_ID_TOKEN_REQUEST_*`, Vault JWT login, STS). |
| **S5** | Decode-and-execute; download-and-execute (judged by host); `eval`; `${IFS}` and escape-sequence obfuscation. |
| **S6** | Reading credential files (`~/.aws/credentials`, runner `_temp` secrets, `.git/config`, …). |
| **S7** | Secrets encoded into the log to get past GitHub's masking. |
| **W1** | New token permissions, judged against intent and whether a known OIDC consumer explains them. |
| **W2** | Privileged triggers: `pull_request_target`, `workflow_run`, comment triggers, pushes to non-default branches. |
| **W3** | Self-hosted runners and runner groups, especially combined with OIDC or untrusted triggers. |
| **W4** | `toJSON(secrets)` and `secrets: inherit`. |
| **W5** | Untrusted input interpolated into scripts (`${{ github.event.pull_request.title }}`). |
| **W6** | Unpinned actions. Workflow lockfiles are respected. |
| **W7** | Composite actions gaining shell steps. |
| **W8** | Caches in privileged workflows that untrusted events can trigger. |
| **W9** | Untrusted data written to `GITHUB_ENV` / `GITHUB_PATH`. |
| **W10** | A docs/lint/label-sounding workflow that gains privileged capabilities. |
| **W11** | Security controls removed or made non-blocking; CODEOWNERS changes. |
| **P1** | Changes to pr-intent's own policy. |
| **U1** | Content that could not be analyzed. Reported, never silently skipped. |

How findings are judged:

- **Only what the PR adds is reported.** Base and head are analyzed separately and subtracted by semantic key, so existing behaviour and moved code do not re-alert.
- **Severity comes from context.** It depends on:
  - the file's role;
  - what the PR claims to be;
  - whether a capability is explained (e.g. `id-token: write` next to `pypa/gh-action-pypi-publish`);
  - combinations (an upload is low; an upload of the environment is critical).
- **Errors are suppressed** (`|| true`, `set +e`): the severity goes up.

## Measured so far

**Corpus:** 19 fixtures (`cargo test` runs all of them).
- 11 malicious, reconstructed from public incidents: HashiCorp 2026, tj-actions, GhostAction, wfx-loot, nx, Ultralytics, PyTorch runners, and others.
- 8 benign look-alikes: trusted publishing, Codecov, rustup, Slack notifications, Dependabot bumps, and others.
- All pass.

**Replay on real history** (every commit touching CI in public repos, scanned against its parent):

| Repos | Commits | FAIL | WARN |
|---|---|---|---|
| zizmor, pip, cosign, ruff (used for tuning) | 790 | 0.0% | 0.6% |
| rustup, flask, golangci-lint (held out) | 371 | 0.0% | 1.3% |

Targets for v0.1: FAIL ≤ 0.1% and WARN ≤ 2% on benign changes.

## What it cannot do

A PR check gates **merges**. It cannot stop code that runs **before** review:
- workflows triggered by pushing a branch, as in the HashiCorp Vault probe;
- a PR's own CI on same-repo branches.

Those need platform controls: push rulesets on `.github/workflows/**`, OIDC trust bound to `job_workflow_ref`, environments, and restricted runner groups. It also cannot see artifacts that differ from source (release tarballs, registry-only payloads) or retargeted tags in other repositories. See [RESEARCH.md §1.5 and §5.6](RESEARCH.md).

## Development

```sh
cargo test --workspace        # unit tests + corpus
cargo clippy --workspace --all-targets -- -D warnings
cargo run -- corpus corpus -v # corpus with full reports for failures
```

Add a corpus fixture for every new rule and every false positive you fix: `corpus/<malicious|benign>/<name>/{pr.json, base/, head/, expected.json}`.

## License

Apache-2.0
