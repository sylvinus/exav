#!/usr/bin/env bash
# Build the WebAssembly modules into wasm/, one per Cargo feature: the modules
# of scripts/wasm-modules.mjs (what each opens, and its memory cap). Needs the
# wasm32-unknown-unknown target and wasm-bindgen-cli at the version Cargo.toml
# pins; wasm-opt is used when present. CARGO_TARGET_DIR and EXAV_WASM_OUT (the
# output folder) are honoured.
set -euo pipefail

cd "$(dirname "$0")/.."
# The modules are published: no path of this machine in them (panic locations).
RUSTFLAGS="$(../../scripts/build-flags.sh)"
export RUSTFLAGS
TARGET=wasm32-unknown-unknown
OUT=${EXAV_WASM_OUT:-wasm}
BUILT=${CARGO_TARGET_DIR:-target}
want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' Cargo.toml)
have=$(wasm-bindgen --version | cut -d' ' -f2)
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen-cli $have, but Cargo.toml pins $want" >&2
  exit 1
fi

# The file, then more wasm-opt flags (the level, when not -Oz).
optimise() {
  if command -v wasm-opt >/dev/null 2>&1; then
    local file=$1
    shift
    wasm-opt -Oz "$@" --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
      --enable-mutable-globals --enable-reference-types --enable-multivalue "$file" -o "$file"
  fi
}

# Each module's memory cap (the most its linear memory may grow to, with the
# reason for each) is in scripts/wasm-modules.mjs, and set at link time
# (`--max-memory`). check-wasm-imports.mjs checks it on the built module.
cap() {
  node scripts/wasm-modules.mjs cap "$1"
}

mkdir -p "$OUT"
for feature in $(node scripts/wasm-modules.mjs features); do
  # The cdylib's file has no hash in its name, so every feature writes the
  # same one, and a feature cargo finds up to date would leave the module
  # another feature built last: it is removed, so that it is linked again.
  # The PDF module draws pages: it is built for speed, with wasm's SIMD (Safari
  # reads it from 16.4), in a directory of its own so that the other modules'
  # dependencies, built for size, stay as they are.
  dir=$BUILT
  flags=$RUSTFLAGS
  level=()
  env=()
  if [ "$feature" = pdf ]; then
    dir=$BUILT/pdf-module
    env=(CARGO_PROFILE_RELEASE_OPT_LEVEL=3)
    flags="$flags -C target-feature=+simd128"
    level=(-O3 --enable-simd)
  fi
  rm -f "$dir/$TARGET/release/exav_viewer.wasm" "$dir/$TARGET/release/deps/exav_viewer.wasm"
  # `cargo rustc`: the cap is for this crate's link only, so the dependencies
  # built for the other features are not rebuilt.
  env RUSTFLAGS="$flags" ${env[@]+"${env[@]}"} cargo rustc --release --target "$TARGET" --target-dir "$dir" \
    --no-default-features --features "$feature" --crate-type cdylib \
    -- -C "link-arg=--max-memory=$(cap "$feature")"
  built=$dir/$TARGET/release/exav_viewer.wasm
  name="exav_viewer_${feature//-/_}"
  wasm-bindgen "$built" --out-dir "$OUT" --out-name "$name" --target web
  optimise "$OUT/${name}_bg.wasm" ${level[@]+"${level[@]}"}
done
# The predefined CMaps, which the PDF module is handed when a page names one,
# and the licence their data is under.
CMAPS=../exav-render-pdf/src/hayro/cmap/assets
cp "$CMAPS/cmaps.brotli" "$OUT/cmaps.brotli"
cp "$CMAPS/LICENSE.txt" "$OUT/cmaps.LICENSE.txt"
# The substitutes of the standard fonts, handed to the PDF module the same way.
FONTS=../exav-render-pdf/src/hayro/font/assets
cp "$FONTS"/Foxit*.pfb "$OUT/"
cp "$FONTS/LICENSE_FOXIT" "$OUT/foxit.LICENSE.txt"
node scripts/check-wasm-imports.mjs "$OUT"
python3 -I ../../scripts/check-build-paths.py "$OUT"
ls -la "$OUT"
