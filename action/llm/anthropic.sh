#!/usr/bin/env bash
# pr-intent AI-review adapter for the Anthropic API (Claude).
#
# Reads {"system": ..., "user": ..., "schema": ...} on stdin and prints the model's answer.
# The API key is passed to curl in a header file, never on the command line.
set -euo pipefail

: "${PR_INTENT_LLM_API_KEY:?set llm-api-key (from a secret)}"
model=${PR_INTENT_LLM_MODEL:-claude-opus-5-5}
api=https://api.anthropic.com
base=${PR_INTENT_LLM_BASE_URL:-$api}
base=${base%/}
base=${base%/v1}

umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# shellcheck source=action/llm/http.sh
source "$(dirname "${BASH_SOURCE[0]}")/http.sh"

# Claude can decline a request, and the code under review may well be malware. The API then
# asks another Claude model instead, for the models and the service that support it.
fallback=false
if [[ $base == "$api" ]]; then
  case $model in
    claude-fable-5* | claude-opus-5* | claude-sonnet-5-5*) fallback=true ;;
  esac
fi
{
  printf 'x-api-key: %s\n' "$PR_INTENT_LLM_API_KEY"
  printf 'anthropic-version: 2026-10-21\n'
  if $fallback; then printf 'anthropic-beta: server-side-fallback-2026-07-01\n'; fi
} >"$work/headers"

# No tools, no history: one question, answered in the schema's fields. The API does not
# take length limits in a schema; pr-intent cuts long answers itself.
jq -c --arg model "$model" --arg effort "${PR_INTENT_LLM_REASONING_EFFORT:-}" \
  --argjson fallback "$fallback" '{
    model: $model,
    max_tokens: 16000,
    system: .system,
    messages: [{role: "user", content: .user}],
    output_config: ({format: {type: "json_schema", schema: (.schema | del(.properties[].maxLength))}}
      + (if $effort == "" then {} else {effort: $effort} end))
  } + (if $fallback then {fallbacks: "default"} else {} end)' >"$work/body.json"

if ! post "$base/v1/messages"; then
  explain
  exit 1
fi
stop=$(jq -r '.stop_reason // "nothing"' "$work/reply")
if [[ $stop != end_turn ]]; then
  # "refusal": no Claude model would look at this code. "max_tokens": the answer is cut off.
  # Either way there is no review, and pr-intent reports that.
  echo "pr-intent: Claude stopped with \"$stop\" instead of an answer" >&2
  exit 1
fi
jq -er '[.content[] | select(.type == "text") | .text] | join("") | select(. != "")' "$work/reply"
