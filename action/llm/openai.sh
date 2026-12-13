#!/usr/bin/env bash
# pr-intent AI-review adapter for OpenAI and other chat-completions APIs (Azure OpenAI,
# Gemini, Groq, OpenRouter, Mistral, Ollama, vLLM, LiteLLM, ...).
#
# Reads {"system": ..., "user": ..., "schema": ...} on stdin and prints the model's answer.
# The API key is passed to curl in a header file, never on the command line.
set -euo pipefail

: "${PR_INTENT_LLM_API_KEY:?set llm-api-key (from a secret)}"
api=https://api.openai.com/v1
base=${PR_INTENT_LLM_BASE_URL:-$api}
base=${base%/}
model=${PR_INTENT_LLM_MODEL:-}
if [[ -z $model && $base == "$api" ]]; then
  model=gpt-6.2-sol
fi
: "${model:?set llm-model}"

umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# shellcheck source=action/llm/http.sh
source "$(dirname "${BASH_SOURCE[0]}")/http.sh"
printf 'Authorization: Bearer %s\n' "$PR_INTENT_LLM_API_KEY" >"$work/headers"
cat >"$work/prompt.json"

# request FORMAT SAMPLING
request() {
  jq -c --arg model "$model" --arg format "$1" --arg sampling "$2" \
    --arg effort "${PR_INTENT_LLM_REASONING_EFFORT:-}" '{
    model: $model,
    response_format: (if $format == "schema"
      then {type: "json_schema", json_schema: {name: "review", strict: true, schema: .schema}}
      else {type: "json_object"} end),
    messages: [
      {role: "system", content: .system},
      {role: "user", content: .user}
    ]
  } + (if $sampling == "fixed" then {temperature: 0} else {} end)
    + (if $effort == "" then {} else {reasoning_effort: $effort} end)' "$work/prompt.json" >"$work/body.json"
  post "$base/chat/completions"
}

# The answer's JSON schema is enforced where the provider can do that, else plain JSON mode.
# Temperature 0 makes small models steadier, but reasoning models (all current OpenAI
# models) reject it. Servers differ in what they accept, so try the next combination.
attempts=("schema fixed" "json fixed" "schema default" "json default")
if [[ $base == "$api" ]]; then
  attempts=("schema default" "json default")
fi
for attempt in "${attempts[@]}"; do
  read -r format sampling <<<"$attempt"
  if request "$format" "$sampling"; then
    if jq -er '.choices[0].message | select(.refusal | not) | .content | select(. != null and . != "")' "$work/reply" 2>/dev/null; then
      exit 0
    fi
    echo "pr-intent: the model declined or returned no answer ($(jq -r '.choices[0].finish_reason // "no reason given"' "$work/reply"))" >&2
    exit 1
  fi
  # No other combination helps against these.
  case $status in 000 | 401 | 402 | 403 | 404 | 429) break ;; esac
done
explain
exit 1
