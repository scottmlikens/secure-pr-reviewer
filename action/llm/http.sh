# shellcheck shell=bash
# Shared by the adapters that call an HTTP API. Sourced after $work (a private temporary
# directory) holds "headers" (with the API key) and "body.json".
# shellcheck disable=SC2154 # $work is set by the adapter

# post URL: send the request and leave the answer in $work/reply. Sets $status. Retries
# what can succeed a moment later: lost connections, rate limits, server errors.
post() {
  local url=$1 attempt pause
  for attempt in 1 2 3 4; do
    # pr-intent enforces the real time limit (--llm-timeout) by stopping the adapter;
    # curl's own limit only has to be longer, since local models can need minutes.
    status=$(curl -sS --max-time "${PR_INTENT_LLM_CURL_TIMEOUT:-900}" \
      -o "$work/reply" -D "$work/reply-headers" -w '%{http_code}' \
      -H @"$work/headers" -H 'Content-Type: application/json' \
      --data-binary @"$work/body.json" "$url") || status=000
    case $status in
      2??) return 0 ;;
      000 | 408 | 409 | 429 | 5??) ;;
      *) return 1 ;;
    esac
    if ((attempt == 4)) || [[ $(reply_header x-should-retry) == false ]]; then
      return 1
    fi
    pause=$(reply_header retry-after)
    [[ $pause =~ ^[0-9]+$ ]] || pause=$((2 ** attempt))
    # A longer wait means a spending or daily limit, which this run cannot sit out.
    ((pause <= 60)) || return 1
    echo "pr-intent: the AI provider answered $status, retrying in ${pause}s" >&2
    sleep "$pause"
  done
}

reply_header() {
  [[ -f $work/reply-headers ]] || return 0
  tr -d '\r' <"$work/reply-headers" | sed -n "s/^$1: *//Ip" | tail -n 1
}

# The provider's own words about what went wrong, on one line.
explain() {
  local message
  message=$(jq -r '.error.message? // .message? // (.error? | strings) // empty' "$work/reply" 2>/dev/null |
    tr -d '\r' | tr '\n' ' ' | cut -c1-300) || true
  echo "pr-intent: the AI provider answered ${status/#000/nothing}${message:+: $message}" >&2
}
