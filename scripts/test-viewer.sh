#!/usr/bin/env bash
# Run the test suites of `crates/exav-viewer`, the @exav/viewer npm package.
#
# Four passes:
#   1. vitest: the core (detection, sources, sessions), the copy step, the
#      CAD renderer's pure parts, the CSV reader, the decoders given to
#      pdf.js against pdf.js's own, the sandboxed frame's protocol and host
#      side, and the gates below. No browser. It needs the wasm modules, so
#      they are rebuilt from the current Rust source first (and their imports
#      and memory caps checked).
#   2. the package: dist/ rebuilt with its frame app, and `check-package.mjs`
#      on what `npm publish` would upload.
#   3. the gates: no sink in the package's own code (check-sinks.mjs); in
#      the built frame and demo, no sink but the reviewed ones
#      (check-bundle-sinks.mjs) and no wasm import off its module's list
#      (check-wasm-imports.mjs).
#   4. playwright: the demo built for production, as a host's bundler builds
#      the package, driven under the demo's Content-Security-Policy in
#      headless Chromium, headless WebKit and Firefox (headed on a virtual
#      display where xvfb-run exists, for its WebGL), each file in the
#      sandboxed frame and again in the page, against samples whose content
#      is known, and every file the demo lists opened from its sidebar
#      (e2e/examples.spec.ts, in both modes, in each browser); and the frame's
#      guarantees (e2e/frame.spec.ts) and text selection and copy in PDF,
#      Word, PowerPoint and Excel files (e2e/selection.spec.ts); and the PDF
#      image decoders under the oldest and the newest pdf.js of the peer
#      range, each in a project of its own (e2e/pdfjs-versions.spec.ts). Then the
#      demo again with its frame published for some formats only
#      (e2e/frame-formats.spec.ts).
#
# USAGE:
#   scripts/test-viewer.sh            # all four passes, the three browsers one after the other
#   scripts/test-viewer.sh --unit     # vitest only, on the wasm/ built last
#
# ENVIRONMENT:
#   EXAV_BROWSER   chromium, firefox or webkit: the playwright passes run in
#                  that browser only, and only its binaries and Chromium's
#                  (the e2e setup records a video with it) are installed. CI
#                  sets it, so that the three browsers run in parallel jobs.
#                  Unset: all three. The other passes run whatever it is.
#   EXAV_EXAMPLES_MODES   sandbox or page (or both, comma separated): the modes
#                  e2e/examples.spec.ts opens each file of the demo in.
#                  Unset: both.
#
# REQUIREMENTS:
#   - node + npm
#   - the wasm32-unknown-unknown target, wasm-bindgen-cli at the version
#     crates/exav-viewer/Cargo.toml pins, and wasm-opt if available (for
#     --unit, only to have built wasm/ once)
#   - beyond --unit: wasm-pack (installed if absent), which builds
#     crates/exav-unpack-wasm/pkg/, the archive plugin's peer; and git and
#     network access to clone github.com/sylvinus/exav-samples, unless
#     EXAV_SAMPLES names a local checkout.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO/crates/exav-viewer"

case "${EXAV_BROWSER:-}" in
  "" | chromium | firefox | webkit) ;;
  *)
    echo "error: EXAV_BROWSER is chromium, firefox or webkit, not '$EXAV_BROWSER'" >&2
    exit 1
    ;;
esac
BROWSERS=(chromium firefox webkit)
if [ -n "${EXAV_BROWSER:-}" ]; then
  BROWSERS=("$EXAV_BROWSER")
fi
# The playwright projects of the browsers.
PROJECTS=()
for browser in "${BROWSERS[@]}"; do
  PROJECTS+=("--project=$browser")
done

if [ ! -d node_modules ]; then
  npm ci || npm install
fi

if [ "${1:-}" = "--unit" ]; then
  if [ ! -f wasm/pdf_decoders.js ]; then
    echo "error: wasm/ is missing: run npm run build:wasm first" >&2
    exit 1
  fi
  npx vitest run
  exit 0
fi

echo "== the wasm modules, from the current source =="
npm run build:wasm

echo "== the package's own code: no sink =="
node scripts/check-sinks.mjs

echo "== vitest =="
npx vitest run

echo "== @exav/unpack-wasm, from the current source =="
# The archive plugin's peer, installed from ../exav-unpack-wasm: built here as
# it ships (scripts/test-js.sh builds it with test-only features).
if ! command -v wasm-pack >/dev/null 2>&1; then
  cargo install wasm-pack --locked
fi
(cd ../exav-unpack-wasm && wasm-pack build --release --target web)

echo "== the package, from the current source =="
npm run build
# After the builds: the sources import the wasm glue, and the demo the built
# Vite plugin, neither of which is checked in.
npm run typecheck
node scripts/check-package.mjs
# The size tables of the documentation, written from this build
# (`npm run sizes`): the same rows, the sizes within a few percent.
node scripts/size-tables.mjs --check

echo "== the demo, and what it ships =="
# Its sidebar's files, and in the build its example files, from
# github.com/sylvinus/exav-samples, or from the checkout EXAV_SAMPLES names.
npm run demo:showcase
rm -rf demo/dist
npm run demo:build
node scripts/check-bundle-sinks.mjs dist/frame/app demo/dist
node scripts/check-wasm-imports.mjs --all dist/frame/app demo/dist

echo "== playwright (the demo in ${BROWSERS[*]}) =="
# Chromium whatever the browser: e2e/delivery-setup.ts records the video
# sample with it.
INSTALL=("${BROWSERS[@]}")
case " ${BROWSERS[*]} " in
  *" chromium "*) ;;
  *) INSTALL+=(chromium) ;;
esac
if [ -n "${CI:-}" ]; then
  npx playwright install --with-deps "${INSTALL[@]}"
else
  npx playwright install "${INSTALL[@]}"
fi
# Firefox's headless mode on Linux has no WebGL, so what is drawn with it would
# be skipped there: it runs headed on a virtual display, where Mesa's software
# GL gives it WebGL2.
if [ "$(uname)" = Linux ] && [ -z "${DISPLAY:-}" ] && command -v xvfb-run >/dev/null 2>&1; then
  HEADLESS=()
  for browser in "${BROWSERS[@]}"; do
    [ "$browser" = firefox ] || HEADLESS+=("--project=$browser")
  done
  if [ "${#HEADLESS[@]}" -gt 0 ]; then
    npx playwright test "${HEADLESS[@]}"
  fi
  case " ${BROWSERS[*]} " in
    *" firefox "*)
      EXAV_FIREFOX_HEADED=1 xvfb-run -a -s "-screen 0 1920x1080x24" npx playwright test --project=firefox
      ;;
  esac
else
  npx playwright test "${PROJECTS[@]}"
fi

echo "== playwright (a frame published for some formats only) =="
# The same demo with the frame's files for PDF, RTF and XLS alone (`formats` of the plugin):
# what it opens must not need a file that was left out, and the other formats
# must end in an error.
FRAME_FORMATS=pdf,rtf,xls
rm -rf demo/dist
EXAV_FRAME_FORMATS=$FRAME_FORMATS npm run demo:build
EXAV_FRAME_FORMATS=$FRAME_FORMATS npx playwright test "${PROJECTS[@]}" e2e/frame-formats.spec.ts
