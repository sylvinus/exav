# yara-x-parser, vendored

The YARA parser of the engine in `src/yara/`. It is
[yara-x](https://github.com/VirusTotal/yara-x)'s `parser/` directory,
yara-x-parser 1.25.0, BSD-3-Clause (`../../../LICENSE-YARA-X`), from the
crates.io release (sha256
`39705c70c5ceb95672f2da41666d6b47bce5b774ac93f67aa105ce6ac3ca2ce7`, commit
`ae2d36586f36726d268d634437ec23c701d941f2`).

It is vendored to build without the syntax-tree crates, `indexmap` and `bstr`,
none of which the AST needs.

The files keep upstream's paths under `src/` (`lib.rs` is `mod.rs` here) and
upstream's formatting (`#[rustfmt::skip]` on the module).

## What differs

- No concrete syntax tree. The AST is built from the parser's events, so `rowan`
  and everything that read its tree are gone: `cst/mod.rs` keeps only `Event`,
  `cst/error_merger.rs` is not here, and `Parser` has no `into_*` methods.
- Not here: `ast/ascii_tree.rs` and `Debug for AST`, `Display for MetaValue`,
  `From<CSTStream> for AST`, `AST::new`, `DFSIter::contexts` and
  `DFSIter::prune`, the `serde` and `logging` features, the doc examples.
- Bytes are `[u8]`: `LiteralString::value` is a `Cow<[u8]>` and
  `MetaValue::Bytes` holds a `Vec<u8>`.
- `OrderedSet` in `parser/mod.rs` in place of `IndexSet`.
- Standard library in place of `itertools`: `next_if` for
  `peeking_take_while`, `position` for `find_position`, `join`, and `coalesce`
  in `ast/cst2ast.rs`.
- No `unsafe` (the crate forbids it): `Token::id` is a match, and literals
  borrowed from the source are checked again with `from_utf8`.
- Paths are `crate::yara::parser::`, and items are `pub(crate)` where `pub`
  would not compile. `mod cst` is `pub(crate)` too: `yara/cut.rs` reads the
  events to find the rule an error is in.
- Of upstream's unit tests only `parser/token_stream.rs`'s are kept.

`logos` still generates the lexer (`tokenizer/mod.rs`).

## Merging a release

Read upstream's diff of `parser/` since the version above and apply it by hand
to the file of the same name. Then set the new version in
`dev-dependencies` of `Cargo.toml` and run

    cargo test -p exav-core --lib yara::parser

which holds this copy to the same AST and errors as the crate of that version
(`../parser_difftest.rs`). Update the version, the hashes and this list.
