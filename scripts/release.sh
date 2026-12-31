#!/usr/bin/env bash
# Gate, review, then publish the workspace to crates.io.
#
# WHY: publishing is irreversible. A crates.io version can be yanked but never
# replaced, and the crates go up one at a time, so a manifest error found on
# crate five leaves four already published against a version that no longer
# builds. Everything that can be checked is therefore checked BEFORE the first
# `cargo publish`, and the run stops for a human in between.
#
# The gate is deliberately wider than CI. CI answers "does this branch work";
# this answers "is this the artifact we mean to ship", which also covers what
# goes INTO the tarballs (`cargo package`), the version floor we promise
# (`rust-version`), and the property that the release does not set off other
# scanners (the self-scan).
#
# USAGE:
#   scripts/release.sh                # gate, review, publish
#   scripts/release.sh --gate-only    # run the checks and stop (safe anywhere)
#   scripts/release.sh --dry-run      # gate + `cargo publish --dry-run`, no upload
#   scripts/release.sh --yes          # skip the interactive pause (CI/automation)
#   scripts/release.sh --skip-tests   # leave out `make test-native`, for a run
#                                     # right after one that passed it (the
#                                     # rest of the gate still runs)
#   scripts/release.sh --resume       # finish a publish that stopped partway:
#                                     # skip the crates crates.io already has
#                                     # (from the commit tagged v<version>)
#
# REQUIREMENTS:
#   - a crates.io token (`cargo login`) for a real publish
#   - the MSRV toolchain, installed on demand below
#   - wasmtime + node if you want the full `make test` rather than the native set
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

CARGO="${CARGO:-cargo}"
# `cargo publish` of one crate resolves the workspace crates published just
# before it, which the minimum age of .cargo/config.toml would leave out.
export CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow
GATE_ONLY=0
DRY_RUN=0
ASSUME_YES=0
SKIP_TESTS=0
RESUME=0
for arg in "$@"; do
  case "$arg" in
    --gate-only) GATE_ONLY=1 ;;
    --dry-run)   DRY_RUN=1 ;;
    --yes|-y)    ASSUME_YES=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    --resume)    RESUME=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

# Publish order. Each crate needs the ones before it already on crates.io, so
# this list is a dependency topological sort, not an alphabetical one.
CRATES=(exav-x86 exav-update exav-qr exav-pe-emu exav-unpack exav-render-shared exav-render-pdf exav-render-cad exav-render-ooxml exav-render-docx exav-render-xlsx exav-render-pptx exav-render exav-imagehash exav-core exav-grep exav)

# The packages with a binary, which `cargo install` builds with their own
# `[profile]`: the workspace's is not packaged, so its two are copied into these
# manifests for the packaging and the publish, and put back on exit.
BINS=(exav-pe-emu exav-unpack exav-render exav-imagehash exav-grep exav)

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAILED: %s\033[0m\n' "$*" >&2; exit 1; }

# The binaries that build a crate the profiles override (zune-jpeg 0.4, for
# TIFF): in the others cargo would warn of an override that matches nothing.
OVERRIDE_BINS=(exav-render exav-imagehash exav-grep exav)

# Which sections of a manifest are the two profiles: `overrides` 1 takes their
# per-package sections too.
PROFILE_SECTION='function wanted(s) {
  return s == "[profile.release]" || s == "[profile.fast-build]" ||
         (overrides && s ~ /^\[profile\.(release|fast-build)\.package\./)
}'

overrides_of() {
  [[ " ${OVERRIDE_BINS[*]} " == *" $1 "* ]] && echo 1 || echo 0
}

# `[profile.release]` and `[profile.fast-build]` of the root Cargo.toml, as
# appended to the manifest of a binary ($1 as for `wanted`).
profile_block() {
  awk -v overrides="$1" "$PROFILE_SECTION"'
       /^\[/ { on = wanted($0); if (on) print "" }
       on && NF && !/^#/' Cargo.toml
}

# The keys of those in manifest $1 ($2 as for `wanted`), one
# `[section] key = value` per line, sorted: cargo reorders them when it
# packages.
profile_keys() {
  awk -v overrides="$2" "$PROFILE_SECTION"'
       /^\[/ { sec = $0; next }
       wanted(sec) && NF && !/^#/ { print sec " " $0 }' "$1" | sort
}

saved=""
tb=""
cleanup() {
  if [ -n "$saved" ]; then
    for c in "${BINS[@]}"; do
      [ ! -f "$saved/$c.toml" ] || cp "$saved/$c.toml" "crates/$c/Cargo.toml"
    done
    rm -rf "$saved"
  fi
  [ -z "$tb" ] || rm -rf "$tb"
}
trap cleanup EXIT

# Once the profiles are in, the tree may differ by those manifests only.
only_profiles_added() {
  local want
  want="$(for c in "${BINS[@]}"; do printf ' M crates/%s/Cargo.toml\n' "$c"; done | sort)"
  [ "$(git status --porcelain | sort)" = "$want" ] \
    || fail "the tree changed during the run: only the profiles of ${BINS[*]} may differ"
}

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
MSRV="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
[ -n "$VERSION" ] || fail "could not read version from Cargo.toml"
[ -n "$MSRV" ] || fail "could not read rust-version from Cargo.toml"

# ─── Gate ──────────────────────────────────────────────────────────────────

step "Clean tree"
# Publishing from a dirty tree ships bytes that are in nobody's git history.
[ -z "$(git status --porcelain)" ] || fail "working tree is dirty: commit or stash first"

if [ "$RESUME" = 1 ]; then
  step "The tree is at the tag v$VERSION"
  HEAD_SHA="$(git rev-parse HEAD)"
  tagged="$(git rev-parse -q --verify "refs/tags/v$VERSION^{commit}")" \
    || fail "no tag v$VERSION: tag the commit the published crates came from"
  [ "$tagged" = "$HEAD_SHA" ] || fail "HEAD is not the commit tagged v$VERSION: check out the tag"
fi

# Fails unless the $1 $VERSION on crates.io is this release: not yanked, and
# packaged from HEAD.
check_published() {
  local c="$1" api="https://crates.io/api/v1/crates/$1/$VERSION" sha
  curl -sSf -A "exav-release-check/$VERSION" "$api" \
    | python3 -I -c 'import json, sys
v = json.load(sys.stdin)["version"]
sys.exit(v["num"] != sys.argv[1] or v["yanked"] is not False)' "$VERSION" \
    || fail "$c: crates.io does not answer with a $VERSION that is not yanked"
  sha="$(curl -sSfL -A "exav-release-check/$VERSION" "$api/download" \
    | tar xzOf - "$c-$VERSION/.cargo_vcs_info.json" \
    | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["git"]["sha1"])')" \
    || fail "$c $VERSION: cannot read the commit of the published crate"
  [ "$sha" = "$HEAD_SHA" ] \
    || fail "$c $VERSION on crates.io was packaged from $sha, not from v$VERSION: bump the version"
}

step "What crates.io has of version $VERSION"
# crates.io answers 403 to a request with no User-Agent, so one is set here:
# without it every probe looks like "already published" and the gate blocks a
# perfectly good release. Only 404 means free; only 200 means taken; anything
# else is an unknown answer and must not be read as either.
published=" "
for c in "${CRATES[@]}"; do
  code="$(curl -sS -A "exav-release-check/$VERSION" -o /dev/null \
            -w '%{http_code}' "https://crates.io/api/v1/crates/$c/$VERSION" || echo 000)"
  case "$code" in
    404) ;;
    200)
      [ "$RESUME" = 1 ] \
        || fail "$c $VERSION already exists on crates.io: bump the version (or --resume a publish that stopped partway)"
      check_published "$c"
      published+="$c "
      echo "  $c: published, will be passed over"
      ;;
    *)   fail "crates.io returned HTTP $code for $c $VERSION: cannot tell whether it is published" ;;
  esac
done
is_published() { [[ "$published" == *" $1 "* ]]; }

step "The npm packages carry the version too, and the changelog describes it"
# The release workflow refuses the tag otherwise, once the crates are published.
for d in crates/exav-unpack-wasm crates/exav-viewer; do
  got="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$d/package.json")"
  [ "$got" = "$VERSION" ] || fail "$d/package.json is $got, not $VERSION"
  got="$(sed -n 's/^version = "\(.*\)"/\1/p' "$d/Cargo.toml" | head -1)"
  [ "$got" = "$VERSION" ] || fail "$d/Cargo.toml is $got, not $VERSION"
done
python3 -I scripts/release-notes.py --version "$VERSION" >/dev/null \
  || fail "CHANGELOG.md has no section for $VERSION"

step "The lock files are up to date"
# Before the cargo calls below, which rewrite a stale one. The last two are
# those of the npm packages, which the release workflow checks.
scripts/check-locked.sh Cargo.toml crates/exav-unpack-wasm/Cargo.toml crates/exav-viewer/Cargo.toml \
  || fail "a Cargo.lock is out of date: update it and commit"

step "Format and lint"
$CARGO fmt --all --check || fail "cargo fmt"
$CARGO clippy --all-targets --features exav-core/http -- -D warnings || fail "clippy"
$CARGO clippy -p exav-core --all-targets --features _unstable-internals -- -D warnings || fail "clippy (_unstable-internals)"
# exav-render's drawing and model readers sit behind features no other crate turns on.
$CARGO clippy -p exav-render --all-targets --features dwg -- -D warnings || fail "clippy (exav-render dwg)"
$CARGO clippy -p exav-render --all-targets --no-default-features --features ifc,step,invoice,dicom,stl,obj,ply,gltf -- -D warnings || fail "clippy (exav-render ifc,step,invoice,stl,obj,ply,gltf)"
$CARGO clippy -p exav-render --all-targets --no-default-features --features office,_office-test-util -- -D warnings || fail "clippy (exav-render office)"

step "Tests"
# The native matrix; `make test` additionally needs wasmtime and node.
if [ "$SKIP_TESTS" = 1 ]; then
  echo "  SKIPPED (--skip-tests): run \`make test-native\` on this commit first"
else
  make test-native || fail "make test-native"
fi

step "MSRV $MSRV actually builds"
# `rust-version` is a promise to anyone pinning an older toolchain, and nothing
# else in the build checks it. A number no one verifies drifts upward silently.
#
# Driven through `rustup run` rather than `cargo +$MSRV`: the `+toolchain`
# prefix is understood by the rustup *shim*, so it fails with "no such command"
# whenever `$CARGO` is a real cargo binary instead, which is what a toolchain
# path in `CARGO`, or a non-rustup install, gives you.
if command -v rustup >/dev/null 2>&1; then
  rustup toolchain install "$MSRV" --profile minimal >/dev/null 2>&1 || true
  rustup run "$MSRV" cargo check --workspace --all-targets \
    || fail "workspace does not build on its declared MSRV $MSRV"
else
  echo "  SKIPPED: needs rustup to install and select the $MSRV toolchain"
fi

step "Build profiles in the manifests of ${BINS[*]}"
# Added after the builds above, where cargo would warn that a member's profile
# is ignored. They are recorded `dirty` in their `.cargo_vcs_info.json`
# and carry the profiles in their `Cargo.toml.orig`.
PROFILES="$(profile_block 1)"
[ -n "$PROFILES" ] || fail "no [profile.release] in Cargo.toml"
saved="$(mktemp -d)"
for c in "${BINS[@]}"; do
  m="crates/$c/Cargo.toml"
  ! grep -q '^\[profile\.' "$m" || fail "$m has a [profile] of its own, which the copy would duplicate"
  cp "$m" "$saved/$c.toml"
  printf '%s\n' "$(profile_block "$(overrides_of "$c")")" >>"$m"
done
only_profiles_added

step "Package contents"
# What actually lands in the tarballs, which is not what `cargo build` sees:
# `exclude` keys, missing files, and anything accidentally swept in. Dirty by
# the profiles alone, which `only_profiles_added` checked.
$CARGO package --locked --workspace --no-verify --allow-dirty || fail "cargo package"

step "The published manifests carry the build profiles"
# Without them `cargo install` builds with cargo's default release profile: no
# overflow checks, no LTO.
for c in "${BINS[@]}"; do
  overrides="$(overrides_of "$c")"
  want="$(profile_keys Cargo.toml "$overrides")"
  got="$(profile_keys <(tar xzOf "target/package/$c-$VERSION.crate" "$c-$VERSION/Cargo.toml") "$overrides")"
  [ "$got" = "$want" ] || fail "$c-$VERSION.crate: its Cargo.toml does not carry the workspace's [profile.release] and [profile.fast-build]"
done

step "The published tarballs build on their own"
# The check `cargo publish --dry-run` cannot do on a first release.
#
# A dry run builds each crate as crates.io would, resolving its dependencies
# FROM crates.io, so on a first release every dependent fails with "no matching
# package named exav-…" and goes unverified. That is exactly when the risk is
# highest: an `exclude` key that drops a file the library needs compiles fine
# here, where the file is still on disk, and fails for the first person to run
# `cargo install`.
#
# So the registry is reconstructed from the tarballs themselves and the binary
# is built from those alone: the same thing `cargo install exav` does. Building
# `exav` covers exav-core, exav-unpack, exav-render, exav-imagehash, exav-pe-emu
# and exav-x86 transitively; `exav-grep` is the other dependent. exav-x86,
# exav-update and exav-qr have no internal dependencies, so their own dry runs
# verify them completely (exav-qr is built here too, as the `qr` feature of
# `exav` and `exav-grep`, a default of both). The members' profiles apply only
# at the root, so they are given to this workspace's root.
tb="$(mktemp -d)"
for c in "${CRATES[@]}"; do
  tar xzf "target/package/$c-$VERSION.crate" -C "$tb" || fail "extracting $c-$VERSION.crate"
done
cat > "$tb/Cargo.toml" <<EOF
[workspace]
members = ["exav-$VERSION", "exav-grep-$VERSION"]
resolver = "2"

[patch.crates-io]
exav-x86 = { path = "exav-x86-$VERSION" }
exav-pe-emu = { path = "exav-pe-emu-$VERSION" }
exav-unpack = { path = "exav-unpack-$VERSION" }
exav-render-shared = { path = "exav-render-shared-$VERSION" }
exav-render-pdf = { path = "exav-render-pdf-$VERSION" }
exav-render-cad = { path = "exav-render-cad-$VERSION" }
exav-render-ooxml = { path = "exav-render-ooxml-$VERSION" }
exav-render-docx = { path = "exav-render-docx-$VERSION" }
exav-render-xlsx = { path = "exav-render-xlsx-$VERSION" }
exav-render-pptx = { path = "exav-render-pptx-$VERSION" }
exav-render = { path = "exav-render-$VERSION" }
exav-imagehash = { path = "exav-imagehash-$VERSION" }
exav-core = { path = "exav-core-$VERSION" }
exav-update = { path = "exav-update-$VERSION" }
exav-qr = { path = "exav-qr-$VERSION" }
exav-grep = { path = "exav-grep-$VERSION" }
$PROFILES
EOF
# The unpacked tarballs are this build's checkout: mapped like the real one.
( cd "$tb" && RUSTFLAGS="$("$REPO/scripts/build-flags.sh" "$tb")" $CARGO build --release ) \
  || fail "the packaged crates do not build on their own: a published file is missing (check the \`exclude\` keys)"
[ -x "$tb/target/release/exav" ] || fail "the packaged build produced no exav binary"
python3 -I scripts/check-build-paths.py --also "$tb" "$tb/target/release/exav" \
  || fail "the binary built from the tarballs holds a path of this machine"
# It has to answer, not just link: a binary that cannot start is not installable.
"$tb/target/release/exav" --version >/dev/null || fail "the packaged exav binary does not run"
echo "  built and ran exav $VERSION from the tarballs alone"

step "No path of this machine in any published tarball"
# Source archives: their tests and docs name /home/x and C:\Users\x as
# examples, so only this machine's own paths (the checkout, the cargo and
# rustup homes, the home directory) are looked for.
crate_files=()
for c in "${CRATES[@]}"; do crate_files+=("target/package/$c-$VERSION.crate"); done
python3 -I scripts/check-build-paths.py --source "${crate_files[@]}" \
  || fail "a crate tarball holds a path of this machine"

step "No EICAR literal in any published tarball"
# The self-scan test covers the source tree; this covers the artifacts, which is
# what other people's scanners actually download. Kept separate because a bad
# `exclude` key can put a fixture back into a tarball without touching a source
# file, and that is exactly the mistake this catches.
needle="$(printf '*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\\4[PA@%%P!O5X' | rev)"
for c in "${CRATES[@]}"; do
  crate_file="target/package/$c-$VERSION.crate"
  [ -f "$crate_file" ] || fail "missing $crate_file"
  # Not `grep -q`, which stops at the match: tar then fails, and under
  # `pipefail` the match would read as none.
  found="$(tar xzOf "$crate_file" | { grep -cF "$needle" || true; })" || fail "cannot read $crate_file"
  [ "$found" = 0 ] \
    || fail "$c-$VERSION.crate carries the EICAR test string: every scanner that sees this download will quarantine it"
done

step "No EICAR literal anywhere in the tracked tree"
# The tarball check above cannot see this: fixtures are excluded from every
# package, so one committed unmasked would ship nothing and still get the
# repository quarantined on clone and stripped by an AV-scanned CI runner.
#
# Deterministic and dependency-free on purpose. Asking a real engine finds
# strictly more (it is how the Mirai and dual-extension fixtures turned up),
# but a check that needs a foreign scanner and a 110 MB database is a check
# that skips on the machine releases are actually cut from, which is a green
# gate that verified nothing. That sweep lives in `make av-audit`, to be run
# when fixtures change. This runs every time, everywhere.
hits="$(git ls-files -z | xargs -0 grep -lF "$needle" 2>/dev/null || true)"
if [ -n "$hits" ]; then
  printf '%s\n' "$hits" >&2
  fail "a tracked file carries the EICAR test string: mask it (see exav_unpack::unmask_fixture)"
fi
echo "  clean across $(git ls-files | wc -l | tr -d ' ') tracked files"

step "Gate passed"
printf 'version   %s\n' "$VERSION"
printf 'MSRV      %s\n' "$MSRV"
printf 'crates    %s\n' "${CRATES[*]}"
ls -lh target/package/*.crate | awk '{printf "  %-8s %s\n", $5, $9}'

if [ "$GATE_ONLY" = 1 ]; then
  echo
  echo "--gate-only: stopping before publish."
  exit 0
fi

# ─── Review ────────────────────────────────────────────────────────────────

step "Review before publishing"
cat <<EOF
Publishing is irreversible: a version can be yanked, never replaced or reused.
The crates go up one at a time, in dependency order, and each is live the moment
it lands, so a failure partway leaves the earlier ones published for good.

Read before continuing:
  * git log --oneline \$(git describe --tags --abbrev=0 2>/dev/null || echo HEAD~10)..HEAD
  * tar tzf target/package/exav-$VERSION.crate | head -40
  * the CHANGELOG entry for $VERSION, if there is one

Order: ${CRATES[*]}
Already on crates.io, passed over:$published
EOF

if [ "$DRY_RUN" = 1 ]; then
  step "Dry run"
  # A dry run builds each crate as crates.io would, which means resolving its
  # dependencies FROM crates.io. On a first release the workspace siblings are
  # not there yet, so every dependent fails with "no matching package named
  # exav-…", a fact about publication order, not a defect in the crate. It is
  # reported rather than treated as a pass, because after the first release
  # those same crates should resolve and a real failure must not hide here.
  only_profiles_added
  skipped=()
  for c in "${CRATES[@]}"; do
    ! is_published "$c" || continue
    log="$(mktemp)"
    if $CARGO publish --locked -p "$c" --dry-run --allow-dirty >"$log" 2>&1; then
      echo "  $c: ok"
    elif grep -qE "no matching package named \`exav|failed to select a version for the requirement \`exav-" "$log"; then
      # The second is the same fact after a first release: the sibling's
      # earlier version is on crates.io, the one this crate needs is not.
      skipped+=("$c")
      echo "  $c: not verifiable yet (a workspace dependency is not on crates.io)"
    else
      cat "$log" >&2
      rm -f "$log"
      fail "dry-run publish of $c"
    fi
    rm -f "$log"
  done
  if [ ${#skipped[@]} -gt 0 ]; then
    echo
    echo "Not verified by this dry run: ${skipped[*]}"
    echo "They can only be checked once their dependencies are published."
  fi
  echo "Dry run complete; nothing was uploaded."
  exit 0
fi

if [ "$ASSUME_YES" != 1 ]; then
  if [ ! -t 0 ]; then
    fail "not a terminal and --yes was not given: refusing to publish unattended"
  fi
  printf '\nType the version (%s) to publish, anything else to abort: ' "$VERSION"
  read -r reply
  [ "$reply" = "$VERSION" ] || { echo "Aborted."; exit 1; }
fi

# ─── Publish ───────────────────────────────────────────────────────────────

# crates.io takes five new crate names, then one every ten minutes: a refusal
# for that is waited out, any other is a failure.
publish_one() {
  local log try
  log="$(mktemp)"
  for try in 1 2 3 4; do
    if $CARGO publish --locked -p "$1" --allow-dirty 2>&1 | tee "$log"; then
      rm -f "$log"
      return 0
    fi
    grep -q "too many new crates" "$log" || break
    [ "$try" = 4 ] || { echo "crates.io limits new crates: trying again in 5 minutes"; sleep 300; }
  done
  rm -f "$log"
  return 1
}

# Checked again: the pause above is time for an edit to land in the tree.
only_profiles_added
for c in "${CRATES[@]}"; do
  ! is_published "$c" || continue
  step "Publishing $c $VERSION"
  publish_one "$c" || fail "publish of $c: the crates before it are already live. If the tree needs no change, tag this commit v$VERSION (do not push it yet) and run with --resume; otherwise bump the version"
  # crates.io indexes asynchronously; the next crate's dependency resolution
  # fails if it runs before this one is queryable.
  echo "waiting for the index to catch up..."
  for _ in $(seq 1 60); do
    # With a User-Agent: crates.io answers 403 to a request without a named one.
    code="$(curl -sS -A "exav-release-check/$VERSION" -o /dev/null -w '%{http_code}' "https://crates.io/api/v1/crates/$c/$VERSION" || echo 000)"
    [ "$code" = "200" ] && break
    sleep 5
  done
done

step "Published $VERSION"
if [ "$RESUME" = 1 ]; then
  echo "Push the tag to trigger the release builds:"
  echo "  git push origin v$VERSION"
else
  echo "Tag the release to trigger the container build:"
  echo "  git tag -a v$VERSION -m 'exav $VERSION' && git push origin v$VERSION"
fi
