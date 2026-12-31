# exav-render-pdf

A PDF renderer in safe Rust: pages into pixels, their text, and what a file says
about itself. The PDF part of [exav-render](../exav-render).

The fonts, character maps and interpreter are a modified copy of
[hayro](https://github.com/LaurenzV/hayro) by the Hayro authors (Apache-2.0 OR
MIT), over the PDF parser in exav-unpack. The `README.md` of each directory of
`src/hayro/` says what differs.

```rust,no_run
use exav_render_pdf::draw::{DrawLimits, View, draw};
use exav_render_pdf::{Document, Use, load};

let limits = DrawLimits::default();
let pdf = load(std::fs::read("file.pdf")?, None, &limits)?;
let document = Document::new(&pdf, limits.clone());
let scene = document.scene(0, Use::Screen).map_err(|gap| format!("{gap:?}"))?;
let view = View::page(scene.size, 2.0);
let page = draw(&scene, &view, &limits, &|| false).map_err(|gap| format!("{gap:?}"))?;
println!("{} by {} pixels of RGBA, left out: {:?}", page.width, page.height, page.gaps);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Features:

- `pdf` (default): pages drawn, encrypted files included. Includes `pdf-cmaps`.
- `pdf-cmaps`: the predefined CJK CMaps are built in (not in WebAssembly).
- `pdf-fonts-handed`: the substitutes of the 14 standard fonts are not built in
  but handed at run time (`hayro::font::handed::set`).
- `text-pdf`: what exav-render's `text::extract_pdf` takes a document's text
  with, for a scanner or a search. The text of a page on screen (`PageText`,
  search included) is part of `pdf`.

`#![forbid(unsafe_code)]`, as are exav-unpack's parser and the decoders.

MIT. The hayro copies, the Foxit fonts, the CMaps and the ICC profiles keep
their licences: see `NOTICE` and `src/hayro/`.
