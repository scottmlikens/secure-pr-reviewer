#!/usr/bin/env bash
# Start a small open model on the runner itself for pr-intent's AI review (`llm: local`).
#
# No account, no API key and no bill, and the code never leaves the runner. Everything
# downloaded is pinned by hash: llama.cpp (a self-contained CPU build, about a week behind
# latest on purpose) and Qwen3-4B (Apache-2.0, 2.5 GB) at a fixed revision.
# The server listens on 127.0.0.1 only; local.sh starts it on first use and scan.sh stops
# it afterwards.
set -euo pipefail

llama_tag=b13023
case $(uname -m) in
  x86_64 | amd64)
    llama_asset="llama-$llama_tag-bin-ubuntu-x64.tar.gz"
    llama_sha256=f5bdd1bd1d7eec4619564063e03dbfb6ed454bc504bd6f93d1ba49d69504c648
    ;;
  aarch64 | arm64)
    llama_asset="llama-$llama_tag-bin-ubuntu-arm64.tar.gz"
    llama_sha256=8680a2ea7f3fa3808a944d1324d26d1748c1c374ae2087f1c3f9f6f3e5c31f41
    ;;
  *)
    echo "::error title=pr-intent::no local AI model build for $(uname -m)"
    exit 2
    ;;
esac
model_file=Qwen3-4B-Q4_K_M.gguf
model_sha256=7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5
model_url="https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/bc640142c66e1fdd12af0bd68f40445458f3869b/$model_file"

dest="${RUNNER_TEMP:?}/pr-intent-local-ai"
port=${PR_INTENT_LOCAL_PORT:-18765}
mkdir -p "$dest/llama"

matches() { echo "$2  $1" | sha256sum --check --status --strict 2>/dev/null; }

fetch() { # url file sha256; a verified file from an earlier attempt is kept
  if [[ -f $2 ]] && matches "$2" "$3"; then
    return
  fi
  curl -fsSL --retry 3 -o "$2.part" "$1"
  if ! matches "$2.part" "$3"; then
    rm -f "$2.part"
    echo "::error title=pr-intent::$(basename "$2") does not match its pinned sha256; refusing to use it"
    exit 2
  fi
  mv -f "$2.part" "$2"
}

# One failed start is enough: without this, every excerpt would wait for it again.
if [[ -e $dest/failed ]]; then
  echo "the local AI model already failed to start in this run"
  exit 2
fi

start=$SECONDS
fetch "https://github.com/ggml-org/llama.cpp/releases/download/$llama_tag/$llama_asset" "$dest/llama.tar.gz" "$llama_sha256"
tar -xzf "$dest/llama.tar.gz" -C "$dest/llama"
fetch "$model_url" "$dest/$model_file" "$model_sha256"
server=$(find "$dest/llama" -type f -name llama-server | head -n 1)
[[ -n $server ]] || { echo "::error title=pr-intent::llama-server is missing from the llama.cpp build"; exit 2; }
echo "Downloaded and verified the local model in $((SECONDS - start))s"

# The answer is one JSON object, so the model's "thinking" is turned off.
LD_LIBRARY_PATH="$(dirname "$server")${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" nohup "$server" \
  --model "$dest/$model_file" --host 127.0.0.1 --port "$port" \
  --ctx-size 6144 --parallel 1 --threads "$(nproc)" --reasoning-budget 0 --no-webui \
  >"$dest/server.log" 2>&1 9>&- & # 9 is local.sh's lock; the server must not hold it
echo $! >"$dest/server.pid"

for _ in $(seq 1 120); do
  # Checked first, so another program answering on this port is never mistaken for it.
  if ! kill -0 "$(cat "$dest/server.pid")" 2>/dev/null; then
    break
  fi
  if curl -fsS --max-time 2 "http://127.0.0.1:$port/health" >/dev/null 2>&1; then
    echo "http://127.0.0.1:$port" >"$dest/url"
    echo "Local model ready after $((SECONDS - start))s"
    exit 0
  fi
  sleep 1
done
kill "$(cat "$dest/server.pid")" 2>/dev/null || true
rm -f "$dest/server.pid"
touch "$dest/failed"
echo "::error title=pr-intent::the local AI model did not start"
tail -n 20 "$dest/server.log"
exit 2
