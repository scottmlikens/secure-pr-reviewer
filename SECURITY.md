# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's [private vulnerability reporting](https://github.com/scottmlikens/secure-pr-reviewer/security/advisories/new) (the Security tab → "Report a vulnerability"). Do not open a public issue or pull request for them.

Leave real API keys, tokens and other secrets out of reports. If one leaked, revoke it first.

pr-intent is maintained in spare time and has no bug bounty.

## What to report

- **A flaw in pr-intent or its action.** For example:
  - content from a pull request that runs a command, sets a workflow output, or injects Markdown or mentions into the comment;
  - the action running code from the pull request;
  - an API key or token that reaches somewhere other than its provider;
  - a way past the check that the downloaded binary was built by this repository's release workflow.
- **A way to get a dangerous change past the check.** For example, a pull request that sends secrets off the runner, or runs downloaded code, and still passes. Report these privately as well, since a public issue would hand out a recipe. Limits already described under "What it cannot do" in the [README](README.md#what-it-cannot-do) are known and do not need a report.

Problems in Copilot, the Anthropic API or the OpenAI API themselves belong with those providers.

## Supported versions

Only the latest release gets fixes. Pin the action by commit SHA, as the README shows, and update the pin when a release fixes a vulnerability.
