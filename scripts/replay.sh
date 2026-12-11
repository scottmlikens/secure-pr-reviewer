#!/usr/bin/env bash
# Replay real history through pr-intent to measure false positives.
#
# For every commit in each repository that touched CI files, scan it against its parent
# (as if it were a one-commit PR titled with the commit subject) and summarize verdicts.
#
#   scripts/replay.sh OUT.jsonl N-COMMITS-PER-REPO REPO_DIR...
#
# Repositories are only read (git objects); nothing in them is executed.
set -euo pipefail
out=$1; n=$2; shift 2
bin=${PR_INTENT_BIN:-$(dirname "$0")/../target/release/pr-intent}
: > "$out"
for repo in "$@"; do
  for c in $(git -C "$repo" log --format=%H -n "$n" -- .github/workflows .github/actions action.yml action.yaml); do
    git -C "$repo" cat-file -e "$c^" 2>/dev/null || continue
    title=$(git -C "$repo" log -1 --format=%s "$c")
    "$bin" scan --repo "$repo" --base "$c^" --head "$c" --title "$title" --format json 2>/dev/null \
      | python3 -I -c '
import json, sys
r = json.load(sys.stdin)
print(json.dumps({"repo": sys.argv[1], "sha": sys.argv[2], "title": r["pr"]["title"], "verdict": r["verdict"],
  "findings": [[f["rule"], f["severity"], f["title"], f["file"], f.get("line")] for f in r["findings"] if f["severity"] != "low"]}))
' "$(basename "$repo")" "$c" >> "$out" || true
  done
done
python3 -I - "$out" <<'PY'
import collections, json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
tot = collections.Counter(r["verdict"] for r in rows)
n = max(1, len(rows))
print(f"{len(rows)} commits: {dict(tot)}  fail={100*tot['fail']/n:.2f}%  warn={100*tot['warn']/n:.2f}%")
for r in rows:
    if r["verdict"] != "pass":
        print(f"-- {r['verdict']} {r['repo']} {r['sha'][:10]} :: {r['title'][:80]}")
        for f in {(f[0], f[1], f[2]) for f in r["findings"]}:
            print(f"     {f[1]:8} {f[0]:4} {f[2][:80]}")
PY
