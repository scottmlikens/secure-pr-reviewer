#!/usr/bin/env bash
# Scan the pull request that triggered this workflow.
#
# The PR's commits are fetched as git objects only: nothing from them is checked out or
# executed, so this is also safe under pull_request_target. The PR title, body, author
# and branch are read by pr-intent from the event payload file, never through the shell.
set -euo pipefail

: "${GITHUB_EVENT_PATH:?}" "${GITHUB_EVENT_NAME:?}" "${GITHUB_SERVER_URL:?}"
case $GITHUB_EVENT_NAME in
  pull_request | pull_request_target) ;;
  *)
    echo "::error title=pr-intent::pr-intent scans pull requests; run it on pull_request or pull_request_target (got $GITHUB_EVENT_NAME)"
    exit 2
    ;;
esac
if ! git rev-parse --git-dir >/dev/null 2>&1; then
  echo "::error title=pr-intent::check out the repository first (actions/checkout)"
  exit 2
fi

read -r number base head < <(jq -r '[.pull_request.number, .pull_request.base.sha, .pull_request.head.sha] | @tsv' "$GITHUB_EVENT_PATH")
sha='^[0-9a-f]{40}([0-9a-f]{24})?$'
if [[ ! $number =~ ^[0-9]+$ || ! $base =~ $sha || ! $head =~ $sha ]]; then
  echo "::error title=pr-intent::unexpected pull request metadata in the event payload"
  exit 2
fi

# Authenticate fetches with the token unless actions/checkout already stored credentials
# (two Authorization headers would be rejected).
if [[ -n ${GH_TOKEN:-} ]] && ! git config --get-all "http.$GITHUB_SERVER_URL/.extraheader" >/dev/null 2>&1; then
  export GIT_CONFIG_COUNT=1
  export GIT_CONFIG_KEY_0="http.$GITHUB_SERVER_URL/.extraheader"
  GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)"
  export GIT_CONFIG_VALUE_0
fi

refs=("$base" "+refs/pull/$number/head:refs/remotes/pr-intent/head")
fetch() { git fetch --no-tags --quiet "$@" origin "${refs[@]}"; }
has_merge_base() { git merge-base "$base" "$head" >/dev/null 2>&1; }

# The comparison is against the merge base, as GitHub shows it, so enough history is
# needed to find it. Deepen a shallow clone step by step before fetching everything.
if [[ $(git rev-parse --is-shallow-repository) == true ]]; then
  fetch --depth=100
  for deepen in 400 2000; do
    has_merge_base && break
    fetch --deepen="$deepen"
  done
  has_merge_base || git fetch --no-tags --quiet --unshallow origin
else
  fetch
fi
# The PR head may have been force-pushed since the event; fetch the exact commit.
git cat-file -e "$head^{commit}" 2>/dev/null || git fetch --no-tags --quiet origin "$head"

# Optional AI review through an adapter (action/llm/*.sh). pr-intent itself never
# makes network calls.
llm_args=()
mode=${PR_INTENT_LLM_MODE:-auto}
# On pull_request, GitHub gives runs for pull requests from forks no secrets, and in
# public repositories a read-only token. Dependabot's runs get only Dependabot secrets.
fork=$(jq -r '.pull_request.head.repo.id != .pull_request.base.repo.id' "$GITHUB_EVENT_PATH")
public=$(jq -r '.repository.private == false' "$GITHUB_EVENT_PATH")
fork_run=false
[[ $GITHUB_EVENT_NAME == pull_request && $fork == true ]] && fork_run=true
case ${PR_INTENT_LLM:-none} in
  none | "") ;;
  local)
    # A small CPU model: short excerpts, patient timeouts, fewer calls.
    llm_args=(--llm-command "$GITHUB_ACTION_PATH/action/llm/local.sh" --llm-mode "$mode"
      --llm-timeout "${PR_INTENT_LLM_TIMEOUT:-600}"
      --llm-max-chunks "${PR_INTENT_LLM_MAX_EXCERPTS:-6}"
      --llm-excerpt-chars "${PR_INTENT_LLM_EXCERPT_CHARS:-8000}")
    ;;
  copilot | anthropic | openai)
    # A review this run cannot make, whatever the pull request holds, is noted in the
    # report rather than raised as a failed review (A0) on every such pull request.
    unavailable=""
    forks="Run pr-intent on pull_request_target to review pull requests from forks too."
    if [[ $PR_INTENT_LLM == copilot ]]; then
      if [[ $fork_run == true && $public == true ]]; then
        unavailable="this pull request comes from a fork, and on pull_request GitHub gives its run a read-only token, which cannot use Copilot. $forks"
      fi
    elif [[ -z ${PR_INTENT_LLM_API_KEY:-} ]]; then
      if [[ $fork_run == true ]]; then
        unavailable="this pull request comes from a fork, and on pull_request GitHub gives its run no secrets. $forks"
      elif [[ ${GITHUB_ACTOR:-} == "dependabot[bot]" ]]; then
        unavailable="Dependabot's runs get only Dependabot secrets. Add the API key there as well to review its pull requests."
      else
        echo "::warning title=pr-intent::llm-api-key is empty, so the AI review cannot run. Is the secret set, and passed as llm-api-key?"
      fi
    fi
    llm_args=(--llm-mode "$mode"
      --llm-timeout "${PR_INTENT_LLM_TIMEOUT:-300}"
      --llm-max-chunks "${PR_INTENT_LLM_MAX_EXCERPTS:-8}"
      --llm-excerpt-chars "${PR_INTENT_LLM_EXCERPT_CHARS:-24000}")
    if [[ -n $unavailable ]]; then
      llm_args+=(--llm-unavailable "$unavailable")
    else
      llm_args+=(--llm-command "$GITHUB_ACTION_PATH/action/llm/$PR_INTENT_LLM.sh")
    fi
    ;;
  *)
    echo "::error title=pr-intent::unknown llm '$PR_INTENT_LLM' (use none, copilot, anthropic, openai or local)"
    exit 2
    ;;
esac

comment_file="${RUNNER_TEMP:?}/pr-intent-comment.md"
local_ai="$RUNNER_TEMP/pr-intent-local-ai"
# State left by an earlier scan could name a process id that now belongs to something else.
rm -f "$comment_file" "$local_ai/server.pid" "$local_ai/url" "$local_ai/failed"
set +e
pr-intent scan \
  --repo . \
  --github-event "$GITHUB_EVENT_PATH" \
  --format github \
  --fail-on "${PR_INTENT_FAIL_ON:-high}" \
  --comment-file "$comment_file" \
  "${llm_args[@]}"
status=$?
set -e

# The local model, if one was started, only serves this scan.
if [[ -s $local_ai/server.pid ]]; then
  kill "$(cat "$local_ai/server.pid")" 2>/dev/null || true
  rm -f "$local_ai/server.pid" "$local_ai/url"
fi

# The sticky comment is a convenience: failing to post it never changes the verdict.
if [[ ${PR_INTENT_COMMENT:-true} == true && -s $comment_file ]]; then
  if ! "$GITHUB_ACTION_PATH/action/comment.sh" "$number" "$comment_file"; then
    if [[ $fork_run == true ]]; then
      echo "::notice title=pr-intent::no pull request comment: on pull_request, GitHub gives the run for a pull request from a fork a read-only token. The result is in the check and the job summary."
    else
      echo "::warning title=pr-intent::could not post or update the pull request comment. Give the job 'pull-requests: write', or set 'comment: false'."
    fi
  fi
fi
exit "$status"
