#!/usr/bin/env bash
# Installs the `hostbound` CLI for the GitHub Action (action.yml).
#
# Downloads the prebuilt binary attached to the release by the Binaries
# workflow. If that release has no binary for this runner, builds it with
# `cargo install` from the same tag instead (slower).
#
# Env: HOSTBOUND_VERSION (`latest`, a tag like `v0.1.5`, or `source` to build
# the action's own checkout), GH_TOKEN.
set -euo pipefail

repo=SohamWalam11/HostBound
version=${HOSTBOUND_VERSION:-latest}
cargo_root="${RUNNER_TEMP:-/tmp}/hostbound-cargo"
bin_dir="${RUNNER_TEMP:-/tmp}/hostbound-bin"

if [[ "$version" == source ]]; then
  cargo install --locked --path "${GITHUB_ACTION_PATH:-.}/cli" --root "$cargo_root"
  echo "$cargo_root/bin" >> "${GITHUB_PATH:-/dev/null}"
  "$cargo_root/bin/hostbound" --version
  exit 0
fi
if [[ "$version" == latest ]]; then
  version=$(gh release view --repo "$repo" --json tagName -q .tagName)
fi

case "${RUNNER_OS:-$(uname -s)}-${RUNNER_ARCH:-$(uname -m)}" in
  Linux-X64 | Linux-x86_64) target=x86_64-unknown-linux-gnu; ext=tar.gz ;;
  Linux-ARM64 | Linux-aarch64) target=aarch64-unknown-linux-gnu; ext=tar.gz ;;
  macOS-X64 | Darwin-x86_64) target=x86_64-apple-darwin; ext=tar.gz ;;
  macOS-ARM64 | Darwin-arm64) target=aarch64-apple-darwin; ext=tar.gz ;;
  Windows-X64) target=x86_64-pc-windows-msvc; ext=zip ;;
  *) target=""; ext="" ;;
esac

mkdir -p "$bin_dir"
asset="hostbound-$target.$ext"
if [[ -n "$target" ]] && gh release download "$version" --repo "$repo" \
    --pattern "$asset" --dir "$bin_dir" --clobber 2> /dev/null; then
  if [[ "$ext" == zip ]]; then
    unzip -o -q "$bin_dir/$asset" -d "$bin_dir"
  else
    tar -xzf "$bin_dir/$asset" -C "$bin_dir"
  fi
  rm -f "$bin_dir/$asset"
  echo "Installed hostbound $version ($target) from the release."
else
  echo "No prebuilt binary for ${target:-this runner} in $version; building with cargo."
  cargo install --locked --git "https://github.com/$repo" --tag "$version" \
    hostbound-cli --root "$cargo_root"
  bin_dir="$cargo_root/bin"
fi

echo "$bin_dir" >> "${GITHUB_PATH:-/dev/null}"
"$bin_dir/hostbound" --version
