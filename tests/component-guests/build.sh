#!/bin/sh
# Rebuilds tests/fixtures/components/*.wasm from the guests in src/bin.
# Requires: rustup target add wasm32-wasip2
set -eu
cd "$(dirname "$0")"
cargo build --release --target wasm32-wasip2
mkdir -p ../fixtures/components
for f in src/bin/*.rs; do
  n=$(basename "$f" .rs)
  cp "target/wasm32-wasip2/release/$n.wasm" "../fixtures/components/$n.wasm"
done
