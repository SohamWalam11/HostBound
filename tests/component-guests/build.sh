#!/bin/sh
# Rebuilds tests/fixtures/components/*.wasm from the guests in src/bin.
# Requires: rustup target add wasm32-wasip2
set -eu
cd "$(dirname "$0")"
cargo build --release --target wasm32-wasip2
mkdir -p ../fixtures/components
for f in src/bin/*.rs; do
  n=$(basename "$f" .rs)
  case $n in write_zeroes|empty_writes) continue ;; esac
  cp "target/wasm32-wasip2/release/$n.wasm" "../fixtures/components/$n.wasm"
done
# The hostile components ship inside the wasm-hostile crate.
mkdir -p ../../wasm-hostile/src/components
for n in write_zeroes empty_writes; do
  cp "target/wasm32-wasip2/release/$n.wasm" "../../wasm-hostile/src/components/$n.wasm"
done
