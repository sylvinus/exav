# fancy-regex, vendored

The backtracking engine for the PCRE subsignatures the `regex` crate cannot
run (lookaround, backreferences, atomic groups). It is
[fancy-regex](https://github.com/fancy-regex/fancy-regex) 0.22.0, MIT
(`LICENSE` here), from the crates.io release (sha256
`1996b6de38a7c9efb92dddfc0f5da1a909aa1bee8a91641da1372caa861157b7`, tag
`0.22.0`, commit `c8c3778f1cde1411280846111acd3c2a30cb1c28`).

It is vendored rather than depended on because exav changes it, and a crate
published on crates.io can only depend on crates.io releases.

Every difference from 0.22.0's `src/` is listed below: the fixes of exav's
own, a fix taken from upstream, the work accounting, and what building it as a
module takes. The fixes of exav's own have not been reported upstream.

## Fixes of exav's own

Each is pinned by a test in `engine/pcre.rs`, run through the translation exav
gives the engine, and each test fails on 0.22.0.

- `optimize.rs`, `check_repeated_concat`: `(?:a+b?a*)+` is rewritten to
  `a+(?:ba*)*`, which lets the optional part follow itself (`abba` matches
  where the original cannot). The rewrite of a repeated `A{L,} (M A{R,})?` now
  needs L to be 0. Pinned by
  `a_repeated_block_with_a_required_start_does_not_repeat_its_middle`.
- `analyze.rs`, `compile.rs`: the size analysis adds and multiplies with
  saturating arithmetic for the minimum size (`min_size * lo` of a repeat, the
  sums over a conditional and over the fragments of a delegate, `go_back` of a
  lookbehind). A signature of nested repeat counts,
  `((((a{65535}){65535}){65535}){65535}){65535}\1`, overflows `usize`: a panic
  where overflow checks are on (this workspace's release profile has them), a
  wrong size where they are off. Pinned by
  `nested_repeat_counts_do_not_overflow_the_size_analysis`.
- `compile.rs`, `can_compile_repeat_nonbacktracking`: a greedy repeat is
  compiled to one delegated search, never backtracked into, only when its atom
  always matches the same number of characters. 0.22.0 also does it for an
  atom such as `a|ab` that shares no character with what follows: the search
  returns one end of the repeat where another is needed, and
  `((?:a|ab)+c(?!y))\1` does not match `abcabc`. Pinned by
  `a_repeat_of_a_variable_atom_backtracks_into_its_iterations`.
- `vm.rs`, `matches_literal_casei`: a caseless back reference over text with a
  byte over 0x7F folds its ASCII letters and compares the other bytes as they
  are. 0.22.0 only takes such text when it is equal byte for byte. Pinned by
  `a_caseless_back_reference_folds_letters_beside_other_bytes`.

## Taken from upstream after 0.22.0

- `optimize.rs`, `check_concat_repeat_triplet`: upstream's commit 7b7e86140
  (2026-12-22). 0.22.0 rewrites three repeats in a row, `X* M? X+`, also when
  they hold a group, are lazy or are not over a single atom, which changes what
  a group captures and which match comes first: `^(a)*b?(a)+;\1` does not match
  `aaa;a`. All three now have to be greedy and over simple atoms, and with a
  bounded last repeat the atom has to be a case-sensitive literal. Pinned by
  `three_repeats_in_a_row_keep_their_captures_and_order` in `engine/pcre.rs`.

## Work accounting

A search is limited by the work it does, not by a count of backtracks, so
that a crafted pattern cannot make a delegated search or a back reference
read an object over and over. exav-core's PCRE path (`count_in` in
`engine/mod.rs`) shares one budget between all the matches of a subsignature.

- `vm.rs`, `STEP_BYTES`: a backtrack costs 32 units, and so does a start
  position the VM passes over because the first instruction cannot match there;
  a byte read costs one. The backtrack limit of the options is multiplied by it
  when the input has no budget of its own.
- `vm.rs`, `spend`: adds to the work of the run and fails with the
  backtrack-limit error past the limit. A back reference charges the length
  of the text it compares. A class sequence charges the bytes its repetitions
  read (`ClassSeqMatcher::run`).
- `vm.rs`, `Extent` and `delegate_read`: a delegated search is charged the
  bytes it reads, found by running the same pattern as a lazy DFA, since the
  regex crate does not report it. When that DFA cannot be built, gives up, or
  clears its cache, the charge is all that follows the start of the search.
  `Delegate` carries its `Extent`; `compile.rs`, `extent_of` builds it with
  the same syntax as the delegate. Each such search is charged at least one.
- The reverse searches of a variable lookbehind (`BackwardsDelegate` and
  `HardVariableLookbehind`) are charged the bytes their DFA reads back, and are
  cut one byte past the room left. A candidate start position kept by the
  second is to cost a backtrack.
- A `Seek` search is not charged: exav does not turn seeking on.
- `input.rs`, `RegexInput::work`: a `Cell` holding the room left. A run draws
  from it and leaves what it did not use, so the searches that share the cell
  share the budget; a run that exhausts it leaves it empty. It makes
  `RegexInput` and what holds one not `Send`.
- `input.rs`, `RegexInput::max_stack`: the backtrack branches a run may hold,
  in place of `MAX_STACK`, which is public.
- `vm.rs`, `run_with`: sets the limit from the cell, or from the options.
- Tests: `the_bytes_a_delegated_search_reads_are_work` and its neighbours in
  `vm.rs`.

## What building it as a module takes

- `lib.rs` is `mod.rs`, without its crate attributes (the doc includes,
  `deny(missing_docs)`, `deny(missing_debug_implementations)`, `no_std`).
- `crate::` is `crate::fancy_regex::`.
- The features are fixed at upstream's defaults: `feature = "std"` and
  `feature = "variable-lookbehinds"` are `true`, `feature =
  "leftmost_longest"` and `feature = "track_caller"` are `false`.
- The edition is 2024: `ref` and `ref mut` binding modifiers are dropped where
  the edition refuses them, and one macro takes `expr_2021`.

exav-core provides its dependencies (`regex-automata`, `regex-syntax`, and
`bit-set` 0.11 where upstream asks for 0.8) and, for the unit tests, `matches`
and `quickcheck`. The unit tests are upstream's, plus those of the changes
above. `lib.rs` declares `extern crate alloc`, and the module skips rustfmt and
the lints. The doc examples are written for fancy-regex as a crate and do not
run here.

## Going back to the crates.io release

Once a release has the fixes above and the work accounting is carried
some other way: `engine/mod.rs` and `yara/matcher.rs` use `STEP_BYTES`, and
`engine/mod.rs` uses `MAX_STACK`, `RegexInput::work` and
`RegexInput::max_stack`, which no release has.

1. Delete this directory, and in `lib.rs` the `mod fancy_regex` declaration and
   `extern crate alloc`.
2. In `Cargo.toml`, add `fancy-regex` with `default-features = false` and the
   features `std`, `unicode`, `perf` and `variable-lookbehinds` (which turns on
   `regex-automata`'s `dfa-search`), and remove `bit-set`, the `matches` and
   `quickcheck` dev-dependencies, and `[lib] doctest = false`.
3. `crate::fancy_regex::` becomes `fancy_regex::` in `engine/mod.rs`,
   `engine/pcre.rs` and `yara/matcher.rs`.
4. `cargo test -p exav-core pcre`, then the `pcre` fuzz target for a few
   minutes.
