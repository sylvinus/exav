# hayro-interpret in exav-render-pdf

A copy of hayro-interpret 0.10.0 (upstream commit
`3edadef18b22fa36c9e836306beac99282fa1ff7`, SHA-256 of the `.crate`
`dfbe7770c59913e595be4ac3b3b05b1330d3dd9a36506f79aa38f6d42bf87d5b`), exav's own code since the copy. It is built
with the `text-pdf` and `pdf` features, with the `cmap` and `font` copies, over
the `syntax` copy of exav-unpack. The licences of upstream (`LICENSE-APACHE`, `LICENSE-MIT`) and its `CHANGELOG.md` are kept
here.

Upstream is followed by hand. Its behaviour fixes up to commit
`828b08a1bbae22040b3394d69a3abdce1e4cf4c5` are taken into this copy, in its
own code.

## What differs from upstream, by behaviour

- Content in a layer hidden by default is interpreted. Upstream leaves out
  what a hidden optional content group holds: marked content under `/OC`, a
  form or an image whose `/OC` entry is hidden, a shading. Here all of it is
  interpreted and handed to the device, and the device is told first whether
  what follows is hidden (`Device::set_hidden`, which does nothing by default).
  A device that draws for a person leaves hidden shapes out; the scanner's
  devices read them like any other, so the text and the codes of a hidden layer
  are scanned. There is no setting.
- The substitutes for the 14 standard fonts are always embedded (no
  `embed-fonts` feature); the 61 predefined cmaps are not (no `embed-cmaps`
  feature: the default cmap resolver finds none).
- `InterpreterWarning::UnsupportedFont` is also sent for a font the content
  names and the resources do not have, which upstream replaces in silence.
  Under `InterpreterSettings::missing_glyphs` it is also sent for text a
  substitute font has no glyph for.
- A glyph is handed to the device with its width (`PositionedGlyph::advance`).
- `InterpreterSettings::stop` is asked between operators, and the interpreter
  stops when it says so. `InterpreterSettings::max_decoded` sets the bound on
  what the streams of the file decode to; `Context::take_stream_cut` says
  whether it was reached.
- `InterpreterWarning::Skipped` is sent for content left out in silence
  upstream: a form, pattern or inline image that does not load, or forms nested
  too deep.
- `InterpreterWarning::Defaulted` is sent where upstream is silent and no shape
  is left out: an unknown colour space, a soft mask that yields none, a shading
  or image object that does not load, an object no resource names.
- `InterpreterWarning::ContentCut` is sent when some content is not read: it
  does not decode or parse, forms are nested too deep, or the bound on work is
  reached.
- Content is given up after eleven path operators in a row without their
  operands, as pdf.js does; `InterpreterSettings::damaged_paths` reads it on,
  for the text and the codes.
- A function is stitched of at most 65,536 others, a sampled one holds at most
  what a stream may decode to and is interpolated along 12 inputs.
- The meshes in use take at most `max_decoded` in all (`pieces.rs`), and the
  gradient of a stitched function has a bounded number of stops. A mesh cut
  short is drawn up to there, and only the low two bits of a flag count.
- A long function or mesh is given up in the middle of a shading, picture or
  colour once the time is out (`StopScope`, `function/stop.rs`).
- A stencil has one bit a sample even when its dictionary says more, and an ICC
  profile that does not decode gives way to the alternate space, as in pdf.js;
  `/SMaskInData 0` does not put aside the soft mask of the graphics state.
- `Device::set_layers` gives the optional content groups and membership rules
  around what follows (nothing by default).
- What interprets content takes its device as `&mut dyn Device`, so that the
  interpreter is compiled once.
- `interpret_annotation` returns whether the annotation had an appearance that
  could be drawn.
- `StencilImage::paint` gives the paint a stencil is filled with.
- The ICC profiles in `assets/` are read from this module's directory.
- The paths of the crate are `crate::hayro::interpret::`, `crate::hayro::font::`
  and `crate::hayro::syntax::`.
- Text shown in a clipping mode clips even when no glyph of it has an outline
  (upstream: no clip), as PDFium and MuPDF do.
- Text filled and stroked in one paint is one `DrawMode::FillAndStroke` run
  (upstream: a fill, then a stroke).
- A DeviceN space whose colorants are all `None` paints through its tint
  transform (upstream: paints nothing), as pdf.js, PDFium and MuPDF do.
- A stitching function's first interval of no length is passed over (upstream
  gives it its one point, as the specification does), as the other engines do.
- A stream that invokes, paints or draws a glyph with itself is refused at the
  second entry and reported as skipped.
- A picture is handed to the device as what it is decoded from
  (`x_object/picture.rs`), and read a row at a time within bounds on pixels and
  bytes, not as decoded pixels. `RgbData`, `LumaData` and `ImageData` are gone.
  A JPEG 2000 picture counts what its decoder holds (`jp2::Headers`) and is
  decoded smaller where that is over the bound (`PlaneRead::coarse`).
- A fill of no area, drawn as a hairline, has a quarter of the ink, as Chrome
  draws it.
- A group whose usage says off is hidden though `/AS` does not name it
  (`pdf/oc.rs`), as Firefox and Chrome do.
