#!/usr/bin/env bash
# Install the pr-intent binary that matches this action's version.
#
# The release binary is downloaded from this action's repository and must pass
# `gh attestation verify`: it has to have been built by this repository's release
# workflow from the matching tag, on a GitHub-hosted runner. Anything else fails.
# With build-from-source (or when the action is used from a local path), pr-intent is
# compiled from the action's own source instead.
set -euo pipefail

: "${GITHUB_ACTION_PATH:?}" "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}"
dest="$RUNNER_TEMP/pr-intent-bin"
mkdir -p "$dest"

version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$GITHUB_ACTION_PATH/Cargo.toml" | head -n 1)
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  echo "::error title=pr-intent::could not determine the pr-intent version from the action's Cargo.toml"
  exit 2
fi
if [[ $(uname -s) != Linux ]]; then
  echo "::error title=pr-intent::pr-intent runs on Linux runners; run this job on ubuntu-latest"
  exit 2
fi

if [[ ${PR_INTENT_BUILD_FROM_SOURCE:-false} == true || -z ${PR_INTENT_REPO:-} ]]; then
  echo "Building pr-intent $version from source"
  cd "$GITHUB_ACTION_PATH"
  rustup toolchain install
  cargo build --release --locked -p pr-intent --target-dir "$RUNNER_TEMP/pr-intent-target"
  install -m 0755 "$RUNNER_TEMP/pr-intent-target/release/pr-intent" "$dest/pr-intent"
else
  case $(uname -m) in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *)
      echo "::error title=pr-intent::unsupported architecture $(uname -m)"
      exit 2
      ;;
  esac
  if ! command -v gh >/dev/null; then
    echo "::error title=pr-intent::the GitHub CLI (gh) is needed to verify the release; use a GitHub-hosted ubuntu runner or build-from-source: true"
    exit 2
  fi
  name="pr-intent-$version-$arch-unknown-linux-musl"
  work=$(mktemp -d)
  echo "Downloading $name from $PR_INTENT_REPO v$version"
  if ! gh release download "v$version" --repo "$PR_INTENT_REPO" --pattern "$name.tar.gz" --dir "$work"; then
    echo "::error title=pr-intent::could not download $name.tar.gz from the v$version release of $PR_INTENT_REPO (is the release published and the repository public?)"
    exit 2
  fi
  if ! gh attestation verify "$work/$name.tar.gz" \
    --repo "$PR_INTENT_REPO" \
    --signer-workflow "$PR_INTENT_REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/v$version" \
    --deny-self-hosted-runners; then
    echo "::error title=pr-intent::the downloaded binary failed build-provenance verification; refusing to run it"
    exit 2
  fi
  tar -xzf "$work/$name.tar.gz" -C "$work"
  install -m 0755 "$work/$name/pr-intent" "$dest/pr-intent"
  rm -rf "$work"
fi

echo "$dest" >>"$GITHUB_PATH"
"$dest/pr-intent" --version
