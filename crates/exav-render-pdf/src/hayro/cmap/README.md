# hayro-cmap in exav-render-pdf

A copy of hayro-cmap 0.1.2 (upstream commit
`3edadef18b22fa36c9e836306beac99282fa1ff7`, SHA-256 of the `.crate`
`06be914cba56425c59b792fcfbb8af6ffa1e9c75c8bdb0fbca56037459c182e3`), exav's own
code since the copy. It is built with the `text-pdf` and `pdf` features, with the
`font` and `interpret` copies, over the `syntax` copy of exav-unpack. The licences of upstream (`LICENSE-APACHE`,
`LICENSE-MIT`), that of the CMaps (`assets/LICENSE.txt`) and its
`CHANGELOG.md` are kept here.

Upstream is followed by hand.

## What differs from upstream, by behaviour

- The predefined CMaps can be given at run time (`set_bundle`), and
  `take_asked` tells that one was looked up while there was none.
- A native build with `pdf-cmaps` holds them; a WebAssembly build never does.
- There is no `embed-cmaps` or `std` feature: the reader of the binary format
  is always built.
- A bundle that does not read is refused instead of panicking, and its
  decompression is bounded by the caller.
- `CMap::parse` hands its `get_cmap` on as `&dyn Fn`, so that the parsers are
  compiled once.
- A `usecmap` of the binary format counts towards the nesting limit.
- A damaged map to Unicode is used as far as it can be read; upstream refuses
  it whole. A damaged encoding is refused.
- Of ranges that overlap, the last one in the file counts.
