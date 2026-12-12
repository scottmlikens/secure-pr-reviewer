#!/usr/bin/env bash
# pr-intent AI-review adapter for the GitHub Copilot CLI.
#
# Reads {"system": ..., "user": ...} on stdin and prints the model's answer. The trusted
# instructions go in -p; the untrusted excerpt arrives on stdin, which the CLI treats
# as context. Copilot runs with no tools (empty --available-tools, non-interactive, so
# anything unapproved is denied), no MCP servers, no custom instructions, a fresh empty
# home and working directory, and an environment that holds nothing but its token.
set -euo pipefail

: "${PR_INTENT_COPILOT:?the Copilot CLI is not installed}"
: "${PR_INTENT_COPILOT_TOKEN:?no token for Copilot (needs copilot-requests: write)}"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/home" "$work/cwd"

request=$(cat)
system=$(jq -r '.system' <<<"$request")
jq -r '.user' <<<"$request" >"$work/excerpt.txt"

args=(-p "$system" -s --no-ask-user --no-custom-instructions --disable-builtin-mcps
  --disable-client-telemetry --no-auto-update --stream off --log-level none)
if [[ -n ${PR_INTENT_LLM_MODEL:-} ]]; then
  args+=(--model "$PR_INTENT_LLM_MODEL")
fi
if [[ -n ${PR_INTENT_LLM_MAX_CREDITS:-} ]]; then
  args+=(--max-ai-credits "$PR_INTENT_LLM_MAX_CREDITS")
fi

cd "$work/cwd"
env -i \
  PATH=/usr/bin:/bin \
  HOME="$work/home" \
  COPILOT_HOME="$work/home" \
  COPILOT_GITHUB_TOKEN="$PR_INTENT_COPILOT_TOKEN" \
  "$PR_INTENT_COPILOT" "${args[@]}" --available-tools <"$work/excerpt.txt"
