#!/usr/bin/env bash
# Create or update pr-intent's single comment on the pull request.
#
#   comment.sh PR_NUMBER COMMENT_FILE
#
# The comment's first line is a marker carrying the verdict. An earlier comment is
# found by that marker *and* by its author: the token's user, or (for the workflow
# token and GitHub App tokens, which cannot look themselves up) a bot account. A
# regular user's comment that copies the marker is never touched, so an attacker cannot
# plant one for us to fill in and later edit to look like a pass. A passing PR gets a
# comment only when there is an earlier one to update (so a fixed PR shows ✅).
set -euo pipefail

number=$1
file=$2
repo=${GITHUB_REPOSITORY:?}
marker='<!-- pr-intent:sticky'

verdict=$(sed -n '1s/^<!-- pr-intent:sticky verdict=\([a-z]*\) -->$/\1/p' "$file")
if [[ -z $verdict ]]; then
  echo "::warning title=pr-intent::the comment file has no pr-intent marker; not posting it"
  exit 0
fi

# A personal token can look up its user. The workflow token (github-actions[bot]) and
# GitHub App installation tokens (<app>[bot]) cannot, so match any bot account then.
author='.user.type == "Bot"'
if me=$(gh api user --jq .login 2>/dev/null) && [[ $me =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]]; then
  author=".user.login == \"$me\""
fi

existing=$(gh api --paginate "repos/$repo/issues/$number/comments" \
  --jq ".[] | select(($author) and (.body | startswith(\"$marker\"))) | .id" | head -n 1)

if [[ -n $existing ]]; then
  gh api -X PATCH "repos/$repo/issues/comments/$existing" -F "body=@$file" >/dev/null
  echo "Updated the pr-intent comment ($verdict)"
elif [[ $verdict != pass ]]; then
  gh api -X POST "repos/$repo/issues/$number/comments" -F "body=@$file" >/dev/null
  echo "Posted a pr-intent comment ($verdict)"
else
  echo "Passed with nothing to report; no comment posted"
fi
