#!/usr/bin/env bash
# pr-intent AI-review adapter for a small model running on the runner itself.
#
# The model is downloaded and started the first time it is needed, so PRs that skip the
# AI review (most of them) never pay for it. scan.sh stops it when the scan ends.
set -euo pipefail

here=$(dirname "${BASH_SOURCE[0]}")
state="${RUNNER_TEMP:?}/pr-intent-local-ai"
mkdir -p "$state"
# One installer at a time: if pr-intent times out and retries while the model is still
# downloading, the retry waits for that download instead of starting a second one.
exec 9>"$state/lock"
flock 9
base=$(cat "$state/url" 2>/dev/null || true)
if [[ -z $base ]] || ! curl -fsS --max-time 2 "$base/health" >/dev/null 2>&1; then
  # Progress goes to stderr: this script's stdout is the model's answer.
  "$here/install-local.sh" >&2
  base=$(cat "$state/url")
fi
exec 9>&-
export PR_INTENT_LLM_BASE_URL="$base/v1" PR_INTENT_LLM_API_KEY=local PR_INTENT_LLM_MODEL=qwen3-4b
export PR_INTENT_LLM_REASONING_EFFORT=
exec "$here/openai.sh"
