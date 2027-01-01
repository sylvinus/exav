#!/usr/bin/env bash
# A timeboxed fuzzing campaign across every target.
#
# WHY A DRIVER AND NOT ONE `cargo fuzz run`: libFuzzer runs one target per
# process, so a campaign that only ever runs the broadest target never touches
# the narrow ones, and the narrow targets are where a decoder or a signature
# compiler gets hostile input directly rather than through a format wrapper.
# This splits a wall-clock budget across all of them and reports what each one
# found, so "we fuzzed for an hour" is attributable rather than a slogan.
#
# Every `fuzz/fuzz_targets/*.rs` is run unless TARGETS names some. WORKERS
# targets are fuzzed at a time (one per core); the builds queue behind cargo's
# lock. A target's slice is what is left of TOTAL, shared among the targets not
# started yet, so a slow build shortens the slices and never the campaign.
#
# Fork mode throughout: the parent keeps going after a child crashes, so one
# pass yields a batch of distinct artifacts to triage instead of stopping at
# the first. The timeout and memory limit are CI's (the smoke run), so a
# finding here is one CI would have made. A unit that takes over SLOW seconds
# is saved too (`slow-unit-*`): those are the ones that time out on a slower
# machine. Each target's corpus persists in a gitignored work dir, so coverage
# accumulates across campaigns. A target's binary is deleted once it has run:
# each is hundreds of megabytes.
#
# The campaign succeeds only if it found nothing and every target was fuzzed
# whole: its log must show that the seeds were all run, that fuzzing lasted the
# target's whole slice and that it ended by itself (`unproven`). A target that
# was skipped, killed or never started is listed with the reason.
#
#   scripts/fuzz-campaign.sh                       # one hour, one worker
#   TOTAL=25200 WORKERS=3 scripts/fuzz-campaign.sh # seven hours, three at a time
#   TARGETS="analyze x86_decode" scripts/fuzz-campaign.sh
#   SMOKE=1 WORKERS=2 scripts/fuzz-campaign.sh     # CI: `smoke_secs` a target, no TOTAL
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

TOTAL="${TOTAL:-3600}"
WORKERS="${WORKERS:-1}"
WORK="${WORK:-$ROOT/tmp/data}"
SLOW="${SLOW:-6}"
KEEP_BINARIES="${KEEP_BINARIES:-0}"
SMOKE="${SMOKE:-0}"
# Building `exav-core` under AddressSanitizer is the memory peak of the whole
# repository: one rustc process, full instrumentation. On a small host it is
# what the OOM killer reaches for, and a killed build is indistinguishable in
# the log from a target that ran and found nothing, so a failed build is
# reported as such, with its log. Several codegen units keep that rustc inside
# a few gigabytes.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
CODEGEN_UNITS="${CODEGEN_UNITS:-16}"
# On aarch64 a fuzz binary has more code than a direct branch reaches (128 MB),
# and GNU ld stops with "relocation truncated to fit: R_AARCH64_CALL26". LLD adds
# the branch thunks. cargo-fuzz adds its flags to RUSTFLAGS; the lld setup in
# .cargo/config.toml does not apply once RUSTFLAGS is set.
if [ "$(uname -m)" = aarch64 ] && command -v ld.lld >/dev/null 2>&1; then
  export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-fuse-ld=lld"
fi
# Order matters when a campaign is cut short: the broadest targets run first.
FIRST="analyze full_pipeline unpack seekable volumes fsimage vdisk imagehash parser_recursion filetype yara pcre clamd icap"
if [ -z "${TARGETS:-}" ]; then
  # The `[[bin]]`s: some files of fuzz_targets/ are modules the targets include.
  all="$(sed -n 's/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml | sed 1d)"
  TARGETS="$FIRST $(printf '%s\n' $all | grep -vxF "$(printf '%s\n' $FIRST)" | tr '\n' ' ')"
fi
# Strings the mutator splices in, for the targets whose input is text or a
# protocol (fuzz/dicts/).
dict_for() {
  case "$1" in
    yara) echo yara ;;
    pcre) echo pcre ;;
    icap) echo icap ;;
    clamd) echo clamd ;;
    markdown) echo markdown ;;
    pdf_draw | pdf_readers | qr_drawn) echo pdf ;;
    office_docx | office_xlsx | office_pptx) echo office ;;
    full_pipeline | ndb_compile | sigs | cvd) echo signatures ;;
  esac
}
# Seconds of fuzzing of a target under SMOKE. The families of targets that share
# most of their code get less each.
smoke_secs() {
  case "$1" in
    pdf_draw | pdf_ops) echo 30 ;;
    office_* | docs_* | sheets_* | slides_*) echo 20 ;;
    fsimage | installers | lzo | markdown | pdf_readers | rar_walk | raw_preview | vdisk | visible_text) echo 20 ;;
    *) echo 60 ;;
  esac
}
# Why target $1 cannot be said to have been fuzzed whole, or nothing. $2 is its
# seconds, $3 its exit code, $4 how many artifacts it left, $5 how many seeds it
# was given.
unproven() {
  local log="$LOGS/run_$1.log" ran kept
  # Fork mode first runs every seed, whatever the time it takes, then says how
  # many it starts from: those that reach something new without a crash.
  kept="$(sed -n 's/^INFO: -fork=.*: \([0-9]*\) seed inputs, starting to fuzz.*/\1/p' "$log")"
  if [ -z "$kept" ]; then
    echo "stopped before its seeds were run (exit $3)"
    return
  elif [ "$kept" = 0 ] && [ "$5" -gt 0 ]; then
    echo "none of its $5 seeds could be used"
    return
  fi
  # The last line of a run that was not killed.
  ran="$(sed -n 's/^INFO: exiting: [0-9]* time: \([0-9]*\)s.*/\1/p' "$log" | tail -1)"
  if [ -z "$ran" ]; then
    echo "interrupted (exit $3)"
  elif [ "$ran" -lt "$2" ]; then
    echo "stopped after $ran of $2 s"
  elif [ "$3" != 0 ] && [ "$4" = 0 ]; then
    echo "exit $3, and no input to show for it"
  fi
}
# Seeds from the test fixtures (scripts/fuzz-seeds.sh), unmasked, so outside
# the repository.
SEEDS="${SEEDS:-${XDG_CACHE_HOME:-$HOME/.cache}/exav-fuzz-seeds}"
HOST="$(rustc +nightly -vV | sed -n 's/^host: //p')"
BIN="$ROOT/fuzz/target/$HOST/release"

n=$(printf '%s\n' $TARGETS | wc -l)
START=$(date +%s)
DEADLINE=$((START + TOTAL))
LOGS="$WORK/fuzzlogs"
mkdir -p "$WORK" "$LOGS"
QUEUE="$WORK/fuzzqueue"
rm -rf "$QUEUE"
mkdir -p "$QUEUE"

[ "$SMOKE" = 1 ] && span="smoke run" || span="${TOTAL}s"
echo "campaign: $n targets, $WORKERS at a time, $span"
scripts/fuzz-seeds.sh "$SEEDS" || exit 1

# Artifacts from earlier campaigns would be reported as this run's findings.
before="$(find fuzz/artifacts -type f 2>/dev/null | sort)"

# Runs the first REPLAYS of what target $1 found again, for what each says: the
# log of fork mode does not have it. ASAN_OPTIONS is $2.
REPLAYS="${REPLAYS:-20}"
FINDINGS="$WORK/findings.tsv"
: >"$FINDINGS"
rm -f "$LOGS"/findings_*.log
replay() {
  local t="$1" f kind out says n=0
  find "$ROOT/fuzz/artifacts/$t" -type f -newer "$QUEUE/$t/started" \
    \( -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' -o -name 'leak-*' \) | sort >"$QUEUE/$t/new"
  : >"$LOGS/findings_$t.log"
  while read -r f; do
    kind="$(basename "$f" | cut -d- -f1)"
    n=$((n + 1))
    says="not run again"
    if [ "$n" -le "$REPLAYS" ]; then
      out="$(ASAN_OPTIONS="$2" RUST_BACKTRACE=1 timeout 60 "$BIN/$t" -runs=1 -timeout=10 -rss_limit_mb=2048 "$f" 2>&1 </dev/null)"
      printf '=== %s\n%s\n' "$f" "$out" >>"$LOGS/findings_$t.log"
      # A panic's place and message, or else libFuzzer's or the sanitizer's line.
      says="$(printf '%s\n' "$out" | grep -a -m1 -A1 'panicked at' | sed 's/.*panicked at //' | tr '\n\t' '  ')"
      [ -n "$says" ] || says="$(printf '%s\n' "$out" | grep -a -m1 '^SUMMARY:')"
      [ -n "$says" ] || says="does not fail when run alone"
    fi
    printf '%s\t%s\t%s\t%s\n' "$t" "$kind" "${f#"$ROOT/"}" "$(printf '%s' "$says" | cut -c1-300)" >>"$FINDINGS"
  done <"$QUEUE/$t/new"
}

worker() {
  local w="$1" t left remaining slice corpus seeds dict d asan code why given
  for t in $TARGETS; do
    # Claim a target: the first worker to make its directory runs it.
    mkdir "$QUEUE/$t" 2>/dev/null || continue
    left=$(printf '%s\n' $TARGETS | while read -r x; do [ -d "$QUEUE/$x" ] || echo "$x"; done | wc -l)
    remaining=$((DEADLINE - $(date +%s)))
    # What is left, shared among this target and those not started, less the
    # build; across WORKERS at a time.
    slice=$(((remaining * WORKERS) / (left + 1) - 180))
    [ "$slice" -lt 30 ] && slice=30
    if [ "$SMOKE" = 1 ]; then
      slice="$(smoke_secs "$t")"
    elif [ "$remaining" -lt 120 ]; then
      echo "[$w] $t skipped: out of time"
      echo "skipped, out of time" >"$QUEUE/$t/result"
      continue
    fi
    printf '[%s] building %s ... ' "$w" "$t"
    if ! cargo +nightly fuzz build --codegen-units "$CODEGEN_UNITS" "$t" \
      >"$LOGS/build_$t.log" 2>&1; then
      echo "FAILED (see $LOGS/build_$t.log)"
      tail -5 "$LOGS/build_$t.log"
      echo "did not build" >"$QUEUE/$t/result"
      continue
    fi
    echo ok
    remaining=$((DEADLINE - $(date +%s)))
    if [ "$SMOKE" != 1 ] && [ "$slice" -gt "$remaining" ]; then
      slice=$remaining
      if [ "$slice" -lt 30 ]; then
        echo "[$w] $t skipped: out of time"
        echo "skipped, out of time" >"$QUEUE/$t/result"
        continue
      fi
    fi
    corpus="$WORK/fuzzwork_$t"
    mkdir -p "$corpus"
    # Read-only seed dirs: the CI's corpus of the target, and the fixtures.
    seeds=""
    [ -d "$ROOT/fuzz/corpus/$t" ] && seeds="$ROOT/fuzz/corpus/$t"
    [ -d "$SEEDS/$t" ] && seeds="$seeds $SEEDS/$t"
    dict=""
    d="$(dict_for "$t")"
    [ -n "$d" ] && dict="-dict=$ROOT/fuzz/dicts/$d.dict"
    # iced-x86, the oracle `x86_decode` compares against, never frees its decoder
    # tables, which LeakSanitizer reports at exit (docs/FUZZING.md).
    asan=""
    [ "$t" = x86_decode ] && asan="detect_leaks=0"
    mkdir -p "$ROOT/fuzz/artifacts/$t" "$LOGS/cwd_$t"
    had="$(find "$ROOT/fuzz/artifacts/$t" -type f | wc -l)"
    # shellcheck disable=SC2086
    given="$(find "$corpus" $seeds -type f -size +0 | wc -l)"
    : >"$QUEUE/$t/started"
    echo "[$w] === $t (${slice}s, corpus $(find "$corpus" -type f | wc -l) inputs) ==="
    # In a directory of its own: fork mode writes `fuzz-N.log` files to the
    # working directory.
    # shellcheck disable=SC2086
    (cd "$LOGS/cwd_$t" && ASAN_OPTIONS="$asan" "$BIN/$t" "$corpus" $seeds \
      -fork=1 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 $dict \
      -artifact_prefix="$ROOT/fuzz/artifacts/$t/" -max_len=65536 \
      -timeout=10 -rss_limit_mb=2048 -report_slow_units="$SLOW" \
      -max_total_time="$slice") >"$LOGS/run_$t.log" 2>&1
    code=$?
    # Counted in the directory: in fork mode a crash is written by a child,
    # whose log is not this one.
    found=$(($(find "$ROOT/fuzz/artifacts/$t" -type f | wc -l) - had))
    why="$(unproven "$t" "$slice" "$code" "$found" "$given")"
    echo "${why:-complete}" >"$QUEUE/$t/result"
    echo "[$w] $t ${why:-complete}: $found new artifacts, $(tail -1 "$LOGS/run_$t.log" | cut -c1-120)"
    replay "$t" "$asan"
    [ "$KEEP_BINARIES" = 1 ] || rm -f "$BIN/$t" "$BIN"/deps/"$t"-* 2>/dev/null
  done
}

for w in $(seq 1 "$WORKERS"); do
  worker "$w" &
done
wait

echo
echo "=== artifacts found by THIS campaign ==="
comm -13 <(printf '%s\n' "$before") <(find fuzz/artifacts -type f 2>/dev/null | sort) || true
echo "(pre-existing artifacts are excluded; see fuzz/artifacts for all)"
# Each target asked for, so that one no worker came to is listed too.
partly="$(for t in $TARGETS; do
  why="$(cat "$QUEUE/$t/result" 2>/dev/null)"
  [ "$why" = complete ] || echo "$t: ${why:-never finished}"
done)"
whole=$((n - $(printf '%s' "$partly" | grep -c .)))
echo "=== fuzzed whole: $whole of $n targets ==="
printf '%s\n' "$partly"
# One line for what differs by its numbers only: how many, target, kind, what
# the first says, and its file.
echo "=== what they say ==="
grouped="$(awk -F'\t' '{ k = $1 FS $2 FS $4; gsub(/[0-9]+/, "N", k); if (!(k in n)) { o[++m] = k; l[k] = $0 } n[k]++ }
  END { for (i = 1; i <= m; i++) print n[o[i]] "\t" l[o[i]] }' "$FINDINGS")"
printf '%s\n' "$grouped"
# On GitHub, the same where it is read without the log.
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Fuzzed whole: $whole of $n targets"
    if [ -n "$partly" ]; then
      echo
      printf '%s\n' "$partly" | sed 's/^/- /'
    fi
    if [ -n "$grouped" ]; then
      printf '\n| Found | Target | Kind | Says | First input |\n|---|---|---|---|---|\n'
      printf '%s\n' "$grouped" | head -100 | tr '|`<>' '/   ' | awk -F'\t' '{ print "| " $1 " | " $2 " | " $3 " | `" $5 "` | " $4 " |" }'
    fi
  } >>"$GITHUB_STEP_SUMMARY"
  [ -z "$partly" ] || printf '%s\n' "$partly" | sed 's/^/::error title=Not fuzzed whole::/'
  if [ -n "$grouped" ]; then
    printf '%s\n' "$grouped" | tr -d '\r%' | awk -F'\t' '{ print "::error title=" $2 " " $3 " (" $1 ")::" $5 }'
  fi
fi
echo "logs: $LOGS"
[ -z "$partly" ] && [ ! -s "$FINDINGS" ]
