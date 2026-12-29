#!/bin/sh
# Fails when a Cargo.lock is out of date with its manifest:
#
#   scripts/check-locked.sh Cargo.toml crates/exav-viewer/Cargo.toml ...
#
# Run it before anything else that calls cargo in a job that releases:
# wasm-pack and upload-rust-binary-action run `cargo metadata` first, which
# rewrites a stale lock file, and `--locked` on the build after it then passes.
set -eu
cd "$(dirname "$0")/.."
[ "$#" -gt 0 ] || { echo "usage: $0 <Cargo.toml>..." >&2; exit 2; }
for manifest in "$@"; do
  cargo metadata --locked --format-version 1 --manifest-path "$manifest" >/dev/null
done
