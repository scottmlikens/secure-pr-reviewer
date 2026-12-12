#!/usr/bin/env bash
# Install a pinned GitHub Copilot CLI for pr-intent's AI review.
#
# Only the platform package (one self-contained binary) is fetched, straight from the
# npm registry, and checked against the sha512 pinned here before it is unpacked. No npm
# install, no install scripts, no dependency ranges. The version is about a week older
# than the newest release on purpose, as a cooldown against compromised publishes.
set -euo pipefail

version=1.0.120
case $(uname -m) in
  x86_64 | amd64)
    pkg=copilot-linux-x64
    integrity=sha512-lh4GSqx3b1Ht89RYvMOUmd9LAxYmZr/qyYdApLPKOkyxo6qoqtDxjZ8g4XFkZIB5XmG6UJux+t3SPfyHByPA6A==
    ;;
  aarch64 | arm64)
    pkg=copilot-linux-arm64
    integrity=sha512-nGg1KtbNFo5//8U6efoV/Dtkw56lwJCu5cUGZirY3tDAPH/8UGlTsZr842AE7HS9d34Nfj0MeDsOE6GnpgbEwQ==
    ;;
  *)
    echo "::error title=pr-intent::no Copilot CLI build for $(uname -m)"
    exit 2
    ;;
esac

dest="${RUNNER_TEMP:?}/pr-intent-copilot"
mkdir -p "$dest"
tgz="$dest/$pkg-$version.tgz"
curl -fsSL --retry 3 -o "$tgz" "https://registry.npmjs.org/@github/$pkg/-/$pkg-$version.tgz"
actual="sha512-$(openssl dgst -sha512 -binary "$tgz" | base64 -w0)"
if [[ $actual != "$integrity" ]]; then
  echo "::error title=pr-intent::Copilot CLI download does not match the pinned sha512; refusing to use it"
  exit 2
fi
tar -xzf "$tgz" -C "$dest" package/copilot
chmod 0755 "$dest/package/copilot"
echo "PR_INTENT_COPILOT=$dest/package/copilot" >>"${GITHUB_ENV:?}"
"$dest/package/copilot" --version
