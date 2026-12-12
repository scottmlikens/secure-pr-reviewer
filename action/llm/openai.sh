#!/usr/bin/env bash
# pr-intent AI-review adapter for OpenAI-compatible chat-completions APIs (OpenAI, Azure
# OpenAI, Gemini, Groq, OpenRouter, Mistral, Ollama, vLLM, LiteLLM, ...).
#
# Reads {"system": ..., "user": ...} on stdin and prints the model's answer. The API key
# is passed to curl in a header file, never on the command line.
set -euo pipefail

: "${PR_INTENT_LLM_API_KEY:?set llm-api-key (from a secret)}"
: "${PR_INTENT_LLM_MODEL:?set llm-model}"
base=${PR_INTENT_LLM_BASE_URL:-https://api.openai.com/v1}

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
umask 077
printf 'Authorization: Bearer %s\n' "$PR_INTENT_LLM_API_KEY" >"$work/headers"

# Enforce the answer's JSON schema where the provider supports it (OpenAI, Ollama, vLLM,
# Gemini, ...); otherwise fall back to plain JSON mode.
request() {
  jq -c --arg model "$PR_INTENT_LLM_MODEL" --arg format "$1" \
    --arg effort "${PR_INTENT_LLM_REASONING_EFFORT:-}" '{
    model: $model,
    temperature: 0,
    response_format: (if $format == "schema"
      then {type: "json_schema", json_schema: {name: "review", strict: true, schema: .schema}}
      else {type: "json_object"} end),
    messages: [
      {role: "system", content: .system},
      {role: "user", content: .user}
    ]
  } + (if $effort == "" then {} else {reasoning_effort: $effort} end)' "$work/prompt.json" >"$work/body.json"
  # pr-intent enforces the real time limit (--llm-timeout) by stopping this adapter;
  # curl's own limit only has to be longer, since local models can need minutes.
  curl -fsS --max-time "${PR_INTENT_LLM_CURL_TIMEOUT:-900}" --retry 2 \
    -H @"$work/headers" -H 'Content-Type: application/json' \
    --data-binary @"$work/body.json" "${base%/}/chat/completions"
}

cat >"$work/prompt.json"
if ! reply=$(request schema); then
  echo "pr-intent: structured output failed, retrying in plain JSON mode" >&2
  reply=$(request json)
fi
jq -er '.choices[0].message.content' <<<"$reply"
