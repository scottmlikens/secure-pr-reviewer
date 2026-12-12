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

jq -c --arg model "$PR_INTENT_LLM_MODEL" '{
  model: $model,
  temperature: 0,
  response_format: {type: "json_object"},
  messages: [
    {role: "system", content: .system},
    {role: "user", content: .user}
  ]
}' >"$work/body.json"

curl -fsS --max-time 110 --retry 2 \
  -H @"$work/headers" -H 'Content-Type: application/json' \
  --data-binary @"$work/body.json" "${base%/}/chat/completions" |
  jq -er '.choices[0].message.content'
