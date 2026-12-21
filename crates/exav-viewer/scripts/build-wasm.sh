#!/usr/bin/env bash
# Build the WebAssembly modules into wasm/, one per Cargo feature: the modules
# of scripts/wasm-modules.mjs (what each opens, and its memory cap), and the
# two decoders pdf.js loads in place of its C and C++ ones, each embedded in
# its fallback module (openjpeg_nowasm_fallback.js, jbig2_nowasm_fallback.js;
# see build-pdf-decoders.mjs). Needs the wasm32-unknown-unknown target and
# wasm-bindgen-cli at the version Cargo.toml pins; wasm-opt is used when
# present.
set -euo pipefail

cd "$(dirname "$0")/.."
# The modules are published: no path of this machine in them (panic locations).
RUSTFLAGS="$(../../scripts/build-flags.sh)"
export RUSTFLAGS
TARGET=wasm32-unknown-unknown
OUT=wasm
PDF=target/pdf-decoders
want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' Cargo.toml)
have=$(wasm-bindgen --version | cut -d' ' -f2)
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen-cli $have, but Cargo.toml pins $want" >&2
  exit 1
fi

optimise() {
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
      --enable-mutable-globals --enable-reference-types --enable-multivalue "$1" -o "$1"
  fi
}

# Each module's memory cap (the most its linear memory may grow to, with the
# reason for each) is in scripts/wasm-modules.mjs, and set at link time
# (`--max-memory`). check-wasm-imports.mjs checks it on the built module.
cap() {
  node scripts/wasm-modules.mjs cap "$1"
}

mkdir -p "$OUT" "$PDF"
for feature in $(node scripts/wasm-modules.mjs features); do
  # The cdylib's file has no hash in its name, so every feature writes the
  # same one, and a feature cargo finds up to date would leave the module
  # another feature built last: it is removed, so that it is linked again.
  rm -f "target/$TARGET/release/exav_viewer.wasm" "target/$TARGET/release/deps/exav_viewer.wasm"
  # `cargo rustc`: the cap is for this crate's link only, so the dependencies
  # built for the other features are not rebuilt.
  cargo rustc --release --target "$TARGET" --no-default-features --features "$feature" --crate-type cdylib \
    -- -C "link-arg=--max-memory=$(cap "$feature")"
  name="exav_viewer_${feature//-/_}"
  case "$feature" in
    pdf-*)
      # A classic script's glue: build-pdf-decoders.mjs wraps it in a function.
      wasm-bindgen "target/$TARGET/release/exav_viewer.wasm" \
        --out-dir "$PDF" --out-name "$name" --target no-modules --no-typescript
      optimise "$PDF/${name}_bg.wasm"
      ;;
    *)
      wasm-bindgen "target/$TARGET/release/exav_viewer.wasm" \
        --out-dir "$OUT" --out-name "$name" --target web
      optimise "$OUT/${name}_bg.wasm"
      ;;
  esac
done
node scripts/build-pdf-decoders.mjs "$PDF" "$OUT"
node scripts/check-wasm-imports.mjs "$OUT"
python3 -I ../../scripts/check-build-paths.py "$OUT" "$PDF"
ls -la "$OUT"
