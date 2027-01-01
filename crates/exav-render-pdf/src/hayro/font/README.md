# hayro-font in exav-render-pdf

A copy of hayro-font 0.6.0 (upstream commit
`3edadef18b22fa36c9e836306beac99282fa1ff7`, SHA-256 of the `.crate`
`7280853684e279fa21a972f6d7da39df7a4833a055c27fa5af95412b721a6c08`), exav's own code since the copy. It is built
with the `text-pdf` and `pdf` features, with the `cmap` and `interpret` copies,
over the `syntax` copy of exav-unpack. The licences of upstream (`LICENSE-APACHE`, `LICENSE-MIT`) and its `CHANGELOG.md`
are kept here.

Upstream is followed by hand. Its behaviour fixes up to commit
`828b08a1bbae22040b3394d69a3abdce1e4cf4c5` are taken into this copy, in its
own code.

## What differs from upstream, by behaviour

- The substitutes for the 14 standard fonts (`assets/`) are always embedded:
  there is no `embed-fonts` feature.
- The paths of the crate are `crate::hayro::font::` and
  `crate::hayro::syntax::` (the parser is the copy in exav-unpack, not
  hayro-syntax from crates.io).
- A code of a composite font that has no CID is as long as its codespace range
  says (upstream reads one byte), and is taken as Unicode when the encoding is
  (`UniGB-UCS2-H`...) and the font is not in the file.
- Text written as the glyph numbers of a common Windows font that is not in the
  file, with no `ToUnicode` or an identity for one, is read by the order of that font's glyphs
  (`windows_order.rs`), for the drawing and for the text.
- SymbolMT, and Symbol in a style, are drawn with the embedded Symbol font, as
  Symbol is.
- A glyph name of an encoding is read up to 256 bytes, a width table up to
  262,144 entries. An entry of a width array that is no number keeps its place
  (upstream ends the array there). With `/LastChar` before `/FirstChar` the
  whole array is read (upstream drops the font).
- The fonts kept are dropped once reading them took more than one stream may
  decode to.
- A `loca` table whose glyphs are out of order is laid out again, unless the
  lengths add up to more than four times the data.
