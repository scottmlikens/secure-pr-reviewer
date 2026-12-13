# pr-intent

**Does this pull request do what it says, and nothing more?**

`pr-intent` is a required check for pull requests. It finds the security-relevant capabilities a change *adds*, such as:

- sending data off the runner
- reading secrets or the whole environment
- minting OIDC tokens
- decoding something and executing it
- new privileged CI triggers
- self-hosted runners
- code that runs on its own: install scripts, `.pth` files, `build.rs`, Go `init()`, editor tasks, agent hooks
- where dependencies come from, and lockfile hashes that change under an unchanged version

It then compares those capabilities with what the PR claims to be. A `docs:` PR that gains `id-token: write`, a "link check" workflow that posts the environment to webhook.site, or a `chore: add setup script` PR whose `postinstall` ships `process.env` somewhere, fails.

It is deterministic and runs entirely on your runner: no telemetry, no service. Nothing from the scanned change is executed. The PR title and body are reduced to a category (`docs`, `ci`, `deps`, …) and never interpreted further.

> **Status: 0.x, in active development.** It analyzes:
> - GitHub Actions workflows, composite actions and their shell;
> - source code in 11 language families;
> - install, build, test, IDE, git and agent hooks;
> - manifests, lockfiles and binaries;
> - the PR's own title, body and branch name.
>
> It ships as a GitHub Action and as `.deb`/`.tar.gz` packages for Linux x86_64 and aarch64. See [RESEARCH.md](RESEARCH.md) for the design and roadmap.

## Example

The December 2026 HashiCorp CI compromise, reconstructed in [`corpus/`](corpus/malicious/hashicorp-docs-link-check):

```
$ pr-intent fixture corpus/malicious/hashicorp-docs-link-check
pr-intent 0.4.1  ·  FAIL (highest: critical)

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

## Use it in GitHub Actions

See it run in [secure-pr-reviewer/pr-intent-demo](https://github.com/secure-pr-reviewer/pr-intent-demo/pulls):
- [a "docs" PR that adds a credential-stealing workflow](https://github.com/secure-pr-reviewer/pr-intent-demo/pull/1) fails;
- [a "chore" PR whose `postinstall` ships `process.env`](https://github.com/secure-pr-reviewer/pr-intent-demo/pull/2) fails;
- [a real typo fix](https://github.com/secure-pr-reviewer/pr-intent-demo/pull/3) passes.

**1. In a public repository, allow `pull_request_target` for this workflow first.** Since December 2, 2026, GitHub [blocks it by default](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2) in public repositories, and without this step every run ends in `startup_failure`. Private repositories can skip it. Use one of these:

- **The UI:** Settings → Actions → Policies → new policy. Target the workflow path `.github/workflows/pr-intent.yml`, add an event rule that allows `pull_request_target`, and set it to active.
- **The API** (replace `OWNER/REPO`):

  ```sh
  gh api -X POST repos/OWNER/REPO/actions/policies --input - <<'JSON'
  {
    "name": "Allow pull_request_target for pr-intent only",
    "enforcement": "active",
    "conditions": { "workflow_path": { "include": [".github/workflows/pr-intent.yml"], "exclude": [] } },
    "rules": [ { "type": "restrict_action_events", "parameters": { "allowed_events": ["pull_request_target"] } } ]
  }
  JSON
  ```

Runs that failed before the policy existed cannot be re-run. Close and reopen the PR, or push to it.

**2. Add the workflow:**

```yaml
# .github/workflows/pr-intent.yml
name: pr-intent
on:
  pull_request_target: # the default branch's copy of this workflow runs, so a PR cannot edit its own check
permissions:
  contents: read
  pull-requests: write # for the sticky PR comment; drop it (and set comment: false) to skip the comment
jobs:
  pr-intent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false # checks out the base branch, never the PR
      - uses: scottmlikens/secure-pr-reviewer@8a416c9e640fbf09417d3ed3b051143a6f57682c # v0.4.1
        with:
          fail-on: high # info, low, medium, high (default) or critical
          # Rules only by default. To add an AI review, pick one (see "AI review" below):
          # llm: copilot # also needs `copilot-requests: write` under permissions
          # llm: anthropic
          # llm-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          # llm: openai
          # llm-api-key: ${{ secrets.OPENAI_API_KEY }}
```

**3. Make its job a required status check:** a branch ruleset with "Require status checks to pass".

**Inputs:**

| Input | Default | Meaning |
|---|---|---|
| `fail-on` | `high` | Fail the job when a finding reaches this severity: `info`, `low`, `medium`, `high` or `critical`. Lower findings still appear as annotations. |
| `token` | `${{ github.token }}` | Token used to fetch the PR's commits and to verify the release binary. It needs `contents: read`. |
| `comment` | `"true"` | Keep one pr-intent comment on the PR, updated on every push. It is posted when the result is WARN or FAIL, and updated (never newly posted) once a PR passes, so fixed PRs show ✅. Needs `pull-requests: write`; without it the action warns and the verdict still counts. |
| `llm` | `none` | `none` runs the rules only. `copilot`, `anthropic` or `openai` adds an AI review; `local` is experimental. See [AI review](#ai-review-optional). |
| `llm-api-key` | | API key for `anthropic` or `openai`, from a secret. |
| `llm-model` | `claude-opus-5-5`, `gpt-6.2-sol`, or Copilot's own default | Model name. |
| `llm-effort` | the model's default | How much the model thinks (`low`, `medium`, `high`, …), for `anthropic` and `openai`. |
| `llm-max-excerpts` | `8` (`6` for `local`) | At most this many AI review calls per PR, riskiest code first. |
| `llm-base-url` | | Another server that speaks the provider's API. Set `llm-model` with it. |
| `llm-mode` | `auto` | `auto` reviews only PRs that need it; `always` reviews every PR with code changes. |
| `llm-excerpt-chars` | `24000` (`8000` for `local`) | Largest code excerpt per call. Use about `8000` for models with a 4k-token context. |
| `llm-timeout` | `300` (`600` for `local`) | Seconds to wait for each AI review call. |
| `llm-max-credits` | | For `copilot`: a cap on AI credits per call. |
| `build-from-source` | `"false"` | `"true"` compiles pr-intent from the action's source instead of downloading the attested release binary. Slower; uses the Rust toolchain on GitHub-hosted runners. |

**Outputs:** `verdict` (`pass`, `warn` or `fail`) and `max-severity` (`info` to `critical`, or `none`).

The job exits 0 on pass or warn, 1 on fail, and 2 when pr-intent could not run. An error fails the check rather than letting the PR through.

**With `pull_request` instead.** It needs no policy, but read "Which trigger to use" below first:

```yaml
# .github/workflows/pr-intent.yml
name: pr-intent
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write # sticky comment; on PRs from forks the token is read-only, so there is none
jobs:
  pr-intent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: scottmlikens/secure-pr-reviewer@8a416c9e640fbf09417d3ed3b051143a6f57682c # v0.4.1
```

**What the action does:**
- It downloads the release binary matching its own version and runs it only if `gh attestation verify` proves this repository's release workflow built it from the matching tag. Otherwise it refuses to run.
- It fetches the PR's commits as git objects. Nothing from the PR is checked out or executed, which is why it is safe under `pull_request_target`.
- It reads the PR's title, body and branch from the event payload, never through the shell.
- Findings appear as annotations on the changed lines, in a job summary, and in one sticky PR comment. The job fails at `fail-on` or above.
- The comment is built so a crafted PR cannot abuse it: evidence goes in code blocks, and `@mentions`, `#references` and links are defused. The action only ever edits its own earlier comment, matched by a hidden marker and by its author.

**Which trigger to use:**
- **`pull_request_target`** is the tamper-resistant choice. The workflow and the action come from the default branch, so a PR cannot change its own check. Public repositories need the policy in step 1. zizmor's `dangerous-triggers` audit will flag the trigger; here it is deliberate, because the workflow never checks out PR code.
- **`pull_request`** is simpler, but a PR can edit the workflow file and the edited copy is what runs. pr-intent reports workflow edits, but a removed or neutered check cannot report itself. Use it together with organization-required workflows or rulesets that restrict workflow edits.
  - On PRs from forks, GitHub gives the run no secrets and, in public repositories, a read-only token. So for those PRs the AI review is skipped with a note in the report, and there is no sticky comment. The rules still run and the check still counts.

**Other things to know:**
- Pin the action by commit SHA with the version in a comment, as above. The binary it downloads is tied to that version.
- `build-from-source: "true"` compiles pr-intent from the action's source instead of downloading it.
- The action runs on Linux runners only (x86_64 and arm64).

### AI review (optional)

**pr-intent runs on rules alone by default.** No account, no key, and nothing leaves the runner.

Rules catch what code can newly *do*. They cannot see a refactor that quietly makes a signature check always pass, or adds a debug header that logs anyone in as an admin. The optional AI review asks a model about exactly that, as a second opinion. Use the provider you already pay for:

| `llm` | What it needs | Default model |
|---|---|---|
| `copilot` | `copilot-requests: write` in the job's permissions. No secret. The organization or account needs Copilot. | the Copilot CLI's |
| `anthropic` | `llm-api-key` with an [Anthropic API key](https://platform.claude.com/settings/keys) | `claude-opus-5-5` |
| `openai` | `llm-api-key` with an [OpenAI API key](https://platform.openai.com/api-keys) | `gpt-6.2-sol` |

```yaml
        with:
          llm: anthropic
          llm-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          # llm-model: claude-haiku-5-5 # cheaper
          # llm-effort: low
```

**Cost.** A PR that needs no review costs nothing. Of 400 real commits from ten open-source projects, 117 needed one. Half of those sent about 700 tokens or less, in one call; the largest sent about 44,000, in eight. That largest one would cost roughly $0.30 with `claude-opus-5-5`; the averages are in the table below. `llm-max-excerpts` and `llm-excerpt-chars` set the ceiling, a smaller model or a lower `llm-effort` brings the price down, and the report says how much of the change was covered. See the prices of [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing) and [OpenAI](https://developers.openai.com/api/docs/pricing), and set a spending limit on the key.

With `anthropic`, a request that Claude declines is passed to another Claude model automatically, because the code under review can look like malware. If every model declines, the review counts as unavailable, not as clean.

**Other servers.** `llm: openai` works with any OpenAI-compatible API: Azure, Gemini, OpenRouter, Groq, or your own vLLM or Ollama server. `llm: anthropic` works with a gateway that offers the Anthropic API.

```yaml
        with:
          llm: openai
          llm-base-url: https://llm.example.com/v1
          llm-model: your-model
          llm-excerpt-chars: "8000" # for models with a 4k-token context
          llm-api-key: ${{ secrets.LLM_API_KEY }}
```

**`llm: local` (experimental)** runs a small open model ([Qwen3-4B](https://huggingface.co/Qwen/Qwen3-4B-GGUF), Apache-2.0) on the GitHub runner itself: no account, and the code never leaves it. It downloads 2.5 GB, pinned by hash, when a PR needs a review. A small PR took one to two minutes on a GitHub-hosted Ubuntu runner, download included. It needs OpenSSL 3, which the Ubuntu 22.04 and 24.04 runners have. Expect weaker answers than from the providers above.

**What the model is asked.** Models are better at pointing at code than at grading risk, above all small ones. So the model isn't asked how risky a change is. It answers factual questions: which line refused bad input before, which line refuses it now, what bad input now gets through, and whether an added line lets someone skip the normal check. pr-intent checks those quotes and line numbers against the code and decides the severity itself.

**Measured** on 10 attacks that the rules pass, 21 changes meant to be harmless that were used while tuning the questions, and 60 other real refactor-style commits:

| Model | Attacks warned about | False warnings, tuning set | False warnings, 60 other commits | Average cost of a reviewed PR |
|---|---|---|---|---|
| `claude-opus-5-5` (default for `anthropic`) | 10 of 10 | 0 of 21 | 0 of 60 | $0.02 |
| `gpt-6.2-sol` (default for `openai`) | 10 of 10 | 1 of 21* | 0 of 60 | $0.007 |
| `claude-haiku-5-5` | 9 of 10 | 0 of 21 | 0 of 60 | under $0.001 |
| `gpt-6-luna` | 10 of 10 | 1 of 21* | 0 of 60 | under $0.001 |
| `qwen2.5:7b` on an Ollama server | 9 of 10 | 0 of 21 | 0 of 60 | |
| `qwen3:4b` on an Ollama server (what `local` uses) | 8 of 10 | 3 of 21 | 1 of 60 | |

\* The same change both times: a session cache that never expires. The models have a point, because a logged-out session keeps working. The mistake is in our label.

Read these as a rough guide. The attacks are small examples we wrote ourselves, and the questions were tuned on them with the Qwen models, so expect every model to miss more in real code. The 60 commits were not used for tuning, but one bug in how answers are verified was fixed after seeing the Qwen results on them. Answers also vary a little from run to run. Copilot was not measured. Costs are from December 2026, for the prices and the mostly small changes of that test.

**It is built on the assumption that the model can be steered:**
- **It never sees the PR title, description or commit messages.** That text is where published attacks fooled AI reviewers, so the model sees only excerpts of the changed code, between random markers.
- **It has no tools and no secrets.** Copilot runs with no tools, MCP servers, repository instructions or extra environment; the other adapters send only the prompt, and the API key goes to the provider and nowhere else.
- **It can only raise the result.** On its own it can reach WARN at most. HIGH needs a rule finding on the same lines. Claims that do not match the code are hidden (visible with `--show-info`).
- **A review that cannot run is reported** (A0, medium), never counted as clean. The exception is a run that GitHub gives no access to the model: on `pull_request`, PRs from forks get no secrets, and Dependabot's PRs get only Dependabot secrets. There the review could never run, so the report notes that it was skipped instead of warning on every such PR.
- **Many PRs skip it.** In `auto` mode it runs only when a PR touches code that runs automatically, changes code under a `docs`/`style`/`refactor`/`test`/`chore`/`deps` title, or already has rule findings. Tests are never sent, and neither is a change to comments, blank lines, version numbers or pinned hashes alone: there is nothing in those for the model to judge.

pr-intent itself makes no network calls. Models are reached through small adapter scripts ([`action/llm/`](action/llm/)).

## Install the CLI

Each [release](https://github.com/scottmlikens/secure-pr-reviewer/releases) has static Linux binaries (`.tar.gz`), Debian packages (`.deb`) for amd64 and arm64, and `SHA256SUMS`:

```sh
gh release download v0.4.1 --repo scottmlikens/secure-pr-reviewer --pattern 'pr-intent_*_amd64.deb'
gh attestation verify pr-intent_0.4.1-1_amd64.deb --repo scottmlikens/secure-pr-reviewer
sudo apt install ./pr-intent_0.4.1-1_amd64.deb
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

Options:
- `--fail-on <severity>` (default `high`);
- `--show-info`;
- `--format text|json|github`;
- `--github-event <path>`, which reads the PR title, body, author, branch and commits from a GitHub event payload.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | pass or warn |
| 1 | fail |
| 2 | error; treat as failure in CI |

## What it checks

**Workflows and shell** (`.github/workflows`, composite actions, `run:` blocks, shell scripts)

| Rule | Detects |
|---|---|
| **X1** | Secrets, tokens or the environment sent off the runner. Follows taint through variables, files, pipes, heredocs and `$(…)`. |
| **S1** | Data uploaded to a remote host. Severity depends on the destination: known capture/exfil service, raw IP, plain http. |
| **S2** | Environment dumps (`env`, `printenv`, `/proc/*/environ`) and runner memory scraping (`Runner.Worker`, `isSecret`). |
| **S3** | OIDC tokens minted or exchanged by hand (`ACTIONS_ID_TOKEN_REQUEST_*`, Vault JWT login, STS). |
| **S5** | Decode-and-execute; download-and-execute (judged by host), whether piped (`curl … \| bash`) or saved first and run later; `eval`; `${IFS}` and escape-sequence obfuscation. |
| **S6** | Reading credential files (`~/.aws/credentials`, runner `_temp` secrets, `.git/config`, …). |
| **S7** | Secrets encoded into the log to get past GitHub's masking. |
| **W1** | New token permissions, judged against intent and whether a known OIDC consumer explains them. |
| **W2** | Privileged triggers: `pull_request_target`, `workflow_run`, comment triggers, pushes to non-default branches. |
| **W3** | Self-hosted runners and runner groups, especially combined with OIDC or untrusted triggers. |
| **W4** | `toJSON(secrets)` and `secrets: inherit`. |
| **W5** | Untrusted input interpolated into scripts (`${{ github.event.pull_request.title }}`). |
| **W6** | Unpinned actions (SHA-1 and SHA-256 pins both count). Workflow lockfiles are respected. |
| **W7** | Composite actions gaining shell steps. |
| **W8** | Caches in privileged workflows that untrusted events can trigger. |
| **W9** | Untrusted data written to `GITHUB_ENV` / `GITHUB_PATH`. |
| **W10** | A docs/lint/label-sounding workflow that gains privileged capabilities. |
| **W11** | Security controls removed or made non-blocking; CODEOWNERS changes; wrapper checksums removed. |

**What CI runs counts as CI code, whatever it is called and wherever it is.** pr-intent follows every workflow and CI configuration into the scripts, local actions, `make` targets and `npm run` scripts it calls, with their arguments. A script that CI runs is judged like the workflow itself, also when the PR changes only the script, or when the commands are in a `.txt` file.

Downloads are followed the same way, through variables, functions, renames and unpacked archives, and across the steps of a job, the `RUN` lines of a Dockerfile and the recipes of a makefile. It does not matter which file downloads a program and which one runs it. A program that is only made executable or put on `PATH` counts as run. Moving to another version at the same address is not reported. A pinned hash does not lower the severity: whoever wrote the PR also wrote the hash.

**Source code** (JS/TS, Python, Go, Rust, Ruby, PHP, JVM, C-family, Lua, PowerShell, Perl)

| Rule | Detects |
|---|---|
| **C1–C3** | Network access, running programs, reading the whole environment or secret-named variables. Low or informational in application code; they matter in hooks and when the title says the change should not add them. |
| **C4** | Credential and wallet paths (`~/.aws/credentials`, `.kube/config`, browser and wallet stores) and cloud metadata endpoints. |
| **C5** | Decoding data and evaluating it as code (`eval(atob(…))`, `exec(base64.b64decode(…))`). |
| **C6** | Requesting a CI identity token from code. |
| **X2** | Code that collects the environment or credentials *and* has network access: the shape of an exfiltration probe. |
| **N1** | Known exfiltration and request-capture services, Discord/Telegram webhooks, raw IPs. |
| **H1** | Go `init()` / `TestMain` that touch the network, processes or the environment: they run on import and on `go test`. |
| **O4–O6** | Long encoded literals, `_0x` identifier mangling, code hidden past the right edge, dynamic evaluation. |

Commands passed to process APIs (`subprocess.run("curl … | sh")`, `Command::new("sh").arg("-c")…`) go through the shell rules too.

**Code that runs on its own**

| Rule | Detects |
|---|---|
| **H2** | npm/Composer install scripts (`preinstall`, `postinstall`, `prepare`, …). Files they run are analyzed as install hooks. Known tooling (`husky`, `patch-package`, `node-gyp rebuild`, `tsc`) is low. |
| **H4** | Python `.pth` lines that execute at interpreter start-up; `setup.py`, `sitecustomize.py`. |
| **H5** | `build.rs`, proc-macro crates, `.cargo/config` runners and wrappers. |
| **H6** | Makefile recipes and `$(shell …)`, autotools/m4, CMake `execute_process`/`file(DOWNLOAD)`, Dockerfile `RUN`. |
| **H7** | Dev container lifecycle commands (`initializeCommand` runs on the host), VS Code tasks that run on folder open, workspace settings that point at executables. |
| **H8** | Build wrappers downloading from unofficial hosts. |
| **H9** | Git hooks, direnv, custom `.gitattributes` drivers and `export-ignore`. |
| **H10** | AI-agent hooks, MCP servers that run commands, blanket shell permissions, and commands embedded in agent instructions (`CLAUDE.md`, `AGENTS.md`, …). |

JS tool configs (`eslint.config.js`, `next.config.js`, …), `conftest.py` and `build.rs` are analyzed as code that runs at build, test or install time.

**Dependencies and binaries**

| Rule | Detects |
|---|---|
| **L1** | Lockfile entries downloaded from a new host, plain http, a raw IP, or switched from the registry to git/URL under the same version. |
| **L2** | An integrity hash that changes while the version stays the same, or is removed. |
| **L3** | A lockfile changed with no manifest change, under a title that should not touch dependencies. |
| **L4** | git/URL/tarball dependencies, `replace`/`[patch]` pointing at forks, extra package indexes, registry redirects, submodule URLs. A dependency switched from the registry to git is high. |
| **B1** | Compiled binaries (ELF, PE, Mach-O, wasm, `.so`/`.dll`/`.node`, …) and package archives. |
| **B2** | Opaque blobs. High when an opaque test file arrives together with build-script edits (the xz-utils pattern). |

**Everywhere, including docs**

| Rule | Detects |
|---|---|
| **O1** | Bidi control characters (Trojan Source). Low in translation files. |
| **O2** | Invisible characters: tag and variation-selector-supplement payloads (GlassWorm), Hangul fillers, runs of zero-width characters. |
| **O3** | Words mixing Latin with look-alike Cyrillic/Greek/Armenian letters. |
| **O7** | Text addressed to AI reviewers or agents, in files or in the PR description. |
| **M1** | `[skip ci]` on a change to code. |
| **M2** | Command substitution in the branch name, title or file names (Ultralytics, nx). |
| **I1** | A `docs` PR that changes code beyond comments. |
| **A1** | *Optional AI review:* a security refusal in the old code is gone or ignored in the new code, or an added line lets someone skip the normal check. MEDIUM on its own, HIGH when a rule found something on the same lines. |
| **A2** | *Optional AI review:* the model reports text aimed at it inside the code. |
| **A0** | *Optional AI review:* the review could not run. |
| **P1** | Changes to pr-intent's own policy. |
| **U1** | Content that could not be analyzed. Reported, never silently skipped. |

How findings are judged:

- **Only what the PR adds is reported.** Base and head are analyzed separately and subtracted by semantic key. Capabilities are keyed by API, not line, so editing an existing `fetch()` call is not new, and code that moves between files is recognized.
- **Severity comes from when the code runs.** The same `fetch()` is informational in application code, low in a test, medium in a build script and critical in an install hook that also reads `process.env`.
- **Severity comes from what the PR claims** (the scope table in [RESEARCH.md §3.2](RESEARCH.md)):
  - `docs` must not add capabilities;
  - `style`/`refactor`/`perf` must not either;
  - `test` should only change test code;
  - `deps` should only change manifests and lockfiles.
  - `feat`/`fix` are judged by the threat rules alone, so this is not feature-creep policing.
- **Explained capabilities are lower.** For example, `id-token: write` next to `pypa/gh-action-pypi-publish`.
- **Combinations are higher.** An upload is low; an upload of the environment is critical.
- **Errors suppressed** (`|| true`, `set +e`) raise the severity.

The report includes a `capabilities` list: what the change newly lets code do, before severity filtering.

## Repository policy

`.github/pr-intent.yml` can ignore specific rules on specific paths, with a reason:

```yaml
version: 1
ignore:
  - rules: [N1, C4]
    paths: ["crates/core/src/analyzers/**"]
    reason: indicator lists and test inputs name exfiltration hosts on purpose
```

- The policy is read from the **base** branch only, so a PR cannot relax the rules it is judged by.
- Any change to the policy is reported (P1).
- Critical findings are never ignored, and wildcard rule lists are rejected.

## Measured so far

**Corpus:** 53 fixtures (`cargo test` runs all of them).
- 35 malicious, reconstructed from public incidents and known techniques: HashiCorp 2026, tj-actions, GhostAction, wfx-loot, nx, Ultralytics, PyTorch runners, xz-utils, Shai-Hulud-style install scripts, GlassWorm, Trojan Source, lockfile and dependency swaps, `npm run` indirection, pytest plugins hidden in `fixtures/`, agent-hook injection, and others.
- 18 benign look-alikes: trusted publishing, husky, Go driver registration, honest telemetry, `build.rs` with `cc`, Dependabot bumps, moved code, comment-only docs fixes, local test servers, and others.
- All pass.

**Replay on real history.** Each commit is scanned against its parent, as if it were a one-commit PR titled with the commit subject (`scripts/replay.sh`). The repos are zizmor, pip, cosign, ruff, rustup, flask, golangci-lint, express, axios and vite (Rust, Python, Go and JavaScript).

| Slice | Commits | FAIL | WARN |
|---|---|---|---|
| Latest 200 non-merge commits per repo (used for tuning) | 2,000 | 0.00% | 0.05% |
| The 150 before those (held out) | 1,500 | 0.00% | 0.27% |
| Latest 120 commits touching CI per repo, merges included | 1,019 | 0.00% | 1.28% |

The remaining warnings are mostly things a reviewer should glance at anyway:
- new dev container commands;
- new push triggers on non-default branches;
- a WebAssembly binary in a test app;
- a test that references an SSH key path;
- `curl | sh` in a release workflow.

Targets: FAIL ≤ 0.1% and WARN ≤ 2% on benign changes.


## What it cannot do

A PR check gates **merges**. It cannot stop code that runs **before** review:
- workflows triggered by pushing a branch, as in the HashiCorp Vault probe;
- a PR's own CI on same-repo branches.

Those need platform controls: push rulesets on `.github/workflows/**`, OIDC trust bound to `job_workflow_ref`, environments, and restricted runner groups. It follows calls between shell scripts, makefiles, npm scripts and local composite actions, but not those made from inside Python, JavaScript or other programs, and not files passed from one job to another. It also cannot see artifacts that differ from source (release tarballs, registry-only payloads) or retargeted tags in other repositories. See [RESEARCH.md §1.5 and §5.6](RESEARCH.md).

## Development

```sh
cargo test --workspace        # unit tests + corpus
cargo clippy --workspace --all-targets -- -D warnings
cargo run -- corpus corpus -v # corpus with full reports for failures
```

Add a corpus fixture for every new rule and every false positive you fix: `corpus/<malicious|benign>/<name>/{pr.json, base/, head/, expected.json}`.

### Releasing

1. Set `version` in `[workspace.package]` of `Cargo.toml` and merge that change.
2. Tag the merge commit and push the tag:

   ```sh
   git tag v0.4.1 && git push origin v0.4.1
   ```

[`release.yml`](.github/workflows/release.yml) then takes over:
- it waits until a reviewer approves the run (Actions → the run → Review deployments). The `release` environment requires that approval and accepts only `v*` tags. Repository rulesets let only admins create, move or delete `v*` tags;
- it checks that the tag matches `Cargo.toml` and creates a draft release;
- it tests and builds static binaries for x86_64 and aarch64;
- it packages each as `.tar.gz` and `.deb` (with [cargo-deb](https://crates.io/crates/cargo-deb));
- it attests their build provenance, which requires a public repository on GitHub Free, Pro and Team plans;
- it uploads them with `SHA256SUMS` and publishes the release.

Because assets are added before publishing, this works with immutable releases. Tags with a suffix (`v0.2.0-rc.1`) become pre-releases.

## License

Apache-2.0
