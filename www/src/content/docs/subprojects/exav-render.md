---
title: exav-render
description: Memory-safe decoders that turn a file into something to draw, raster and DICOM images into pixels, PDF pages into pictures, DWG and DXF drawings and IFC, STEP, STL, OBJ, PLY, glTF and 3MF models into GPU-ready buffers, electronic invoices into the values of a page, Word, Excel and PowerPoint files into pages, and older and open office documents into XLSX, PPTX and DOCX, behind @exav/viewer and exav-imagehash.
---

**Memory-safe decoders that turn a file into something to draw.** The Rust
library under [@exav/viewer](/viewer/)'s WebAssembly
modules, and the decoding half of [exav-imagehash](/subprojects/exav-imagehash/),
which hashes the pixels it returns. The crate is `forbid(unsafe_code)`.

```toml
[dependencies]
exav-render = "0.0.5"                                            # images
exav-render = { version = "0.0.5", features = ["dwg"] }           # and drawings
exav-render = { version = "0.0.5", features = ["ifc", "stl"] }    # and models
exav-render = { version = "0.0.5", features = ["office"] }        # and office documents
```

## Images

PNG, GIF, JPEG, TIFF, BMP, WebP, ICO, PNM, QOI, DDS, farbfeld, Radiance
HDR, JPEG 2000 and JBIG2 (feature `image`, default; each format after the
first five is a feature of its own, all on by default: `webp`, `ico`, `pnm`,
`qoi`, `dds`, `ff`, `hdr`, `jp2`, `jbig2`). OpenEXR is left out: its crate
brings `rayon-core` and `smallvec`.

```rust
use exav_render::image::decode_any;

let bytes = std::fs::read("scan.tiff")?;
let pixels = decode_any(&bytes, 64 << 20)?; // at most 64 MiB of pixels
let rgba = pixels.to_rgba8();
# Ok::<(), Box<dyn std::error::Error>>(())
```

`decode` takes the format, `decode_any` reads it off the bytes. Both refuse
an image whose pixels would exceed the limit before allocating them;
the limit is the caller's (the scanner gives `--max-object-bytes`, with no
fixed ceiling). `DECODE_MAX`, 512 MiB, is the `image` crate's default that
ClamAV decodes with, for a caller that has no setting of its own, and the most
pixels a JBIG2 region may declare. `Pixels` holds what the decoder produced, at its
bit depth, so a hash can be computed on exactly the samples a reference
implementation sees.

The decoders are the versions libclamav 1.5.4 links: that is what lets
exav-imagehash reproduce `sigtool --fuzzy-img` to the bit. JPEG and TIFF go
through exav-render-shared's `src/image_codecs/`, the `image` crate's own
decoders over a zune-jpeg without its SIMD code, its only `unsafe`. A JPEG is
hashed with the rounding the databases' hashes have, and shown with libjpeg's.
An image that libclamav's decoders refuse is given to the hash as `decode_any`
reads it.

With the `icc` feature (default), `decode_any` and a RAW preview give sRGB for a
TIFF, BMP, JPEG 2000 or JPEG XL that carries a colour profile or names another
colour space, and for a RAW preview in Display P3 or Adobe RGB. A damaged
profile, or one of another space than the file's samples, is ignored. `decode`,
which hashes, applies none. PNG, JPEG and the other formats are given as
stored.

JPEG 2000 (feature `jp2`: JP2 and JPX files, and bare codestreams) and
JBIG2 (feature `jbig2`: single-page files, sequential or random-access),
both default, are decoded by
[hayro-jpeg2000](https://crates.io/crates/hayro-jpeg2000) and
[hayro-jbig2](https://crates.io/crates/hayro-jbig2) (MIT OR Apache-2.0),
which are `forbid(unsafe_code)` and are built without their `simd` feature
(fearless_simd, whose intrinsics are `unsafe`). libclamav decodes neither;
exav-imagehash hashes them like the other formats, so a `fuzzy_img#`
signature made from a PNG matches the same picture stored as JPEG 2000 or
JBIG2.

JPEG XL (feature `jxl`, not a default: libclamav does not decode it and it is
the largest decoder here) is decoded by
[zenjxl-decoder](https://crates.io/crates/zenjxl-decoder) (BSD-3-Clause), a
fork of the libjxl team's jxl-rs that is `forbid(unsafe_code)` unless its
`allow-unsafe` feature is on, and is built without its SIMD. The first frame
comes back as 8-bit grey with alpha or RGBA, in sRGB, a codestream or a
container alike. The caller's budget is the decoder's: its pixel and memory
limits are set from it, so a file declaring more than the budget is refused
from its header. `@exav/viewer`'s image module has it.

## Camera RAW

Feature `raw`, a default. A RAW file holds the sensor data and, beside it,
JPEG previews of several sizes, sometimes an uncompressed RGB one. The reader
is exav-unpack's (`exav_unpack::raw`, which the scanner lists every preview
with, as members of the file); `exav_render::image::raw` finds them with it and
`decode_any` shows the largest the budget allows, as 8-bit pixels with the Exif
orientation applied (the JPEG's own, else the file's). When the largest preview
is a thumbnail (under 1,024 pixels on its longer side) or there is none, the
picture is developed from the sensor data at half its size
(`exav_render::image::raw::develop` does it whatever the previews are, and
`Info::developed` says which was shown): the linearization table, black and
white levels, white balance, the colour matrix to sRGB and the sRGB curve, one
pixel to each 2 by 2 cell of the colour filter array (3 by 3 for X-Trans). It
reads DNG (uncompressed or lossless JPEG, strips or tiles, colour filter array
or linear raw; lossy DNG as 8-bit JPEG tiles; not JPEG XL DNG), Canon CR2,
Minolta MRW, Olympus ORF, Nikon NEF and other TIFF/EP files of uncompressed
samples, and Fujifilm RAF of uncompressed X-Trans samples, within the same
`max_alloc` as any decode. A file with no preview whose sensor data is not one
of these (CR3 and the compressed layouts) is `Error::NoPreview`, not a blank.

```rust
use exav_render::image::{decode_any, raw, DECODE_MAX};

let bytes = std::fs::read("IMG_0001.CR3")?;
assert_eq!(raw::detect(&bytes), Some(raw::Kind::Cr3));
let pixels = decode_any(&bytes, DECODE_MAX)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

| Family | Read as |
|---|---|
| DNG (and the Leica, Ricoh, Pentax, GoPro and phone files that are DNG), Canon CR2, Phase One IIQ | TIFF directories |
| Olympus ORF (`IIRO`, `IIRS`, `MMOR`), Panasonic RW2, RAW and Leica RWL (`IIU`) | TIFF directories with the makers' own magic numbers |
| Nikon NEF and NRW, Sony ARW, SR2 and SRF, Pentax PEF, Samsung SRW, Hasselblad 3FR, Kodak, Epson, Mamiya, Leaf | TIFF/EP directories: told from a plain TIFF by sensor data in the file (a colour filter array, a maker's compression, the DNG tags), or by a camera maker's name beside a SubIFD or a thumbnail |
| Canon CR3 | an ISO base media file (`ftyp` brand `crx `); the orientation is in its metadata boxes |
| Fujifilm RAF, Sigma X3F, Canon CRW | a signature, then a search for the JPEG streams |
| Minolta MRW | a signature; it holds no JPEG, so it is `NoPreview` |

Detection is by the first bytes and, for a TIFF-structured file, its
directories, never the name. A plain TIFF, even one that kept a camera's Make
tag, is not claimed: `Format::detect` and `decode` read every TIFF as TIFF
(which is what exav-imagehash must do), and only `decode_any` and
`raw::decode` try a RAW file first.

The previews of a TIFF-structured file are listed from the tags the
specifications give them: JPEGInterchangeFormat, and strips of JPEG or of
8 or 16-bit RGB or grey (taken by their high byte), in every directory the
chain, the SubIFDs and the Exif pointer reach. Every file is also searched for
JPEG streams, which is where the makers keep theirs (maker notes, boxes,
sections): a stream counts when its marker segments are well formed up to a
first scan, with a baseline, extended sequential or progressive frame of
8 bits. Lossless JPEG, which is what sensor data is compressed with, is not
read as a preview (the developer reads it as sensor data), and neither is the baseline JPEG of a lossy DNG's linear raw data, which
the directory that holds it tells apart. The reader takes the largest, tries
the next when one does not decode, and counts each as the RGBA the page holds
(four bytes a pixel, six when it must be turned) against the budget, so a
preview over it gives way to a smaller one.

Every offset and count in the file is checked against the data. A directory is
read once, at most 64 are read, nested at most 3 deep, with at most 1,024
entries and 65,536 strips each; at most 512 JPEG start markers are tried and
64 streams kept, each walked once. A file that panics a decoder is
`Undecodable`. The `raw_preview` fuzz target runs all of it.

## Markdown

Feature `markdown`, not a default. CommonMark with tables and strikethrough is
read by [pulldown-cmark](https://crates.io/crates/pulldown-cmark) (MIT), built
without its `html` and `simd` features so that no markup is made and the crate
is `forbid(unsafe_code)`, and folded into a tree of `Block`s and `Inline`s
with no step that recurses on the input.

```rust
use exav_render::markdown::{parse, Block};

let doc = parse("# Title\n\nSome *text* and [a link](https://example.com).");
assert!(matches!(doc.blocks[0], Block::Heading { level: 1, .. }));
let json = doc.to_json(); // the shape @exav/viewer's page reads
```

Raw HTML is text (a `<script>` is the characters `<script>`), and an image is
its alt text. A link is kept only for an absolute `http:`, `https:` or
`mailto:` address of at most 2048 bytes without a space, control, line or
paragraph separator or bidirectional control character and, for the web ones,
without credentials
(`https://bank.example@evil.example`); any other is its label alone. Quotes and
lists nest to 10 and what is deeper is kept as text, inlines to 32, a table
has at most 64 columns, and past 100,000 nodes the rest of the document is
left out and `Document::truncated` says so. It reads in linear time on every
hostile input tried (1 MB of unclosed brackets, emphasis runs, backticks,
nested quotes and lists, wide tables), and the `markdown` fuzz target checks
the bounds and the JSON.

## Office documents

Word, Excel and PowerPoint files (DOCX, XLSX, PPTX) are drawn into pixels by
exav's own Office engine (the crates `exav-render-docx`, `exav-render-xlsx` and
`exav-render-pptx`, which can be used alone): a changed, render-only copy of the
drawing part of [BetterOffice](https://github.com/openooxml/betteroffice)
(Rust, Apache-2.0), with no unsafe code. It draws for `exav-render` and for
[@exav/viewer](/viewer/), so a server and a browser place the same text in the
same way. Older and open formats are converted to DOCX, XLSX or PPTX first, by
the converters below.

```sh
exav-render report.docx -o page.png
exav-render report.pptx --thumbnail 320x180 -o small.png
```

The pages of a Word file, the slides of a presentation and the sheets of a
workbook are drawn, with no office suite and no system font. Nothing is
recalculated and no macro runs. Fonts come from the program or from `--fonts`:
Exav Sans C (Carlito renamed) and Caladea stand for Calibri and Cambria, with
the same widths, and emoji are drawn in one colour. Drawing is bounded; what is left out at a limit,
or cannot be drawn, is reported and the rest of the file is still drawn. SVG
pictures are drawn from the PNG copy that Office stores beside them.

In the library this is `exav_render::office_draw`, with a feature a format, so
that a build links only what it draws: `docx` (documents), `xlsx` (workbooks)
and `pptx` (presentations), each with the older and open formats of its kind.
`office-draw` is all three. None is a default; `thumbnail` and `cli` take all
three.

### Converters

Features `office-sheets`, `office-slides` and `office-docs`, or `office` for
the three; none is a default. The modules `exav_render::sheets`, `slides` and
`docs` turn a document that the Office engine does not read into the Open XML
package it does: a spreadsheet into XLSX, a presentation or a drawing into
PPTX, a text document into DOCX. This is how `@exav/viewer` opens them: the
three modules run in workers, one wasm module each. They are written from
published specifications and from what other converters do with sample files
(their output, never their code); the notices are in the crate's `NOTICE`.

```rust
use exav_render::sheets::{convert, Format, Limits};

let bytes = std::fs::read("budget.ods")?;
let xlsx = convert(&bytes, Format::Ods, &Limits::default())?.xlsx;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Nothing is recalculated and no macro runs: a formula keeps its text and its
cached result. A password-protected file is refused (`Error::Encrypted`),
except an XLS encrypted with Excel's default password, which opens.

| Module | To | Reads |
|---|---|---|
| `sheets` | XLSX | Excel 2.x to 2003 (BIFF2 to BIFF8, templates and workspaces; a lenient compound file reader), ODS, FODS and OTS, Apple Numbers (3 and later, '08 and '09), and the text formats Excel opens from a .xls name: XML Spreadsheet 2003, HTML tables and SYLK |
| `slides` | PPTX | PowerPoint 95 and 97 to 2003 (.ppt, .pps, .pot; 2 to 4 are recognised and reported as unsupported), ODP, FODP and OTP, Apple Keynote of every version; and drawings: ODG, OTG and FODG, and Visio 2013 and later (VSDX, VSDM, VSTX, VSTM) |
| `docs` | DOCX | Word 6 to 2003 (.doc, .dot), ODT, OTT and FODT, RTF, Word 2003 XML, Word's HTML (and its MHT form) and Apple Pages (text, page size and margins) |

Each module has a `detect(head, kinds)` that says what a file is to it, by the
file's first 16 KiB and by the formats its container says it may be (a
compound file's streams, a ZIP's members: `exav_unpack::cfb::compound_kinds`
and `exav_unpack::package_kinds`): the format it converts the file from, or a
package shown as it is. `@exav/viewer` asks it in its sniff module, and the
scanner's text view uses its rules for flat files, so that both type a file
the same way.

What each keeps:

- **Spreadsheets**: values, formulas as text with their cached results, styles
  and number formats, merges, conditional formats, validations, comments,
  links, pictures, shapes and charts.
- **Presentations**: masters, placeholders, styles, shapes with their
  geometry, text, pictures, tables and charts, every property resolved in the
  PPTX written. `convert_first` converts the first slides only, and
  `convert_first_from` reads a package part by part from any `Read + Seek`
  source, so that one that fetches byte ranges fetches only what the slides
  converted need.
- **Drawings**: a page becomes a slide, named as the page is, in the size of
  the largest page. An ODG, OTG or FODG drawing leaves out the layers that are
  not displayed. A Visio drawing is read through its masters and styles, the
  formulas where a master's depend on the instance, geometry rows and
  splines, text, pictures, layers, hyperlinks and the theme's colours. The
  Visio reader is written from Microsoft's published Visio file format
  reference and [MS-VSDX]. The binary `.vsd` and the Visio 2003 XML `.vdx`
  are not read: `@exav/viewer` sends them to an external converter.
- **Text documents**: styles stay styles; sections with their headers and
  footers, lists, tables, notes, comments, fields, pictures and OfficeArt
  shapes. Tracked changes in a DOC and in Word 2003 XML are drawn as
  strike-through and underline.

Every conversion is bounded by `Limits`, one for the three modules (and one
`Error`), and fails with `Error::TooLarge` rather than convert part of a
document. The error's `kind()` is `not-format`, `encrypted`, `unsupported`,
`too-large` or `malformed`. The table gives the defaults; a module counts the
limits that are about its documents. The scanner, for the text of a document,
derives the limits from `--max-object-bytes` (the sizes equal to it, the
counts in proportion to it from the numbers below, which the default 256 MiB
gives); the viewer's entry points take their own.

| Limit | Default | Counted by |
|---|---|---|
| Input | 512 MiB | all |
| Memory the model and the output may take | 1 GiB | all |
| One decompressed part | 256 MiB | all |
| Cells | 4,000,000 | `sheets` (the cells written), `docs` (the cells of tables) |
| Sheets | 4,096 | `sheets` |
| Slides | 10,000 | `slides` |
| Shapes | 1,000,000 | `slides` |
| Paragraphs | 5,000,000 | `docs` |

The `sheets_*`, `slides_*` and `docs_*` fuzz targets run the readers and the
writers (`docs/FUZZING.md`).

The `docs` converter is a prototype: the pages of a converted DOC, for one, can
break differently from the original's.

### Speed

Release build, native. A drawing converts in a few milliseconds:
ODG in a median 1 ms (90th percentile 2.6 ms, slowest 19 ms), FODG in a median
1 ms (90th percentile 4.8 ms), VSDX in a median 3 ms (90th percentile 32 ms;
the slowest, a 13 MB file, 1.2 s). In wasm it is several times slower. Reading
only the text of a document is faster than converting it:

| Format | Text only | Converted |
|---|---|---|
| Spreadsheets (`sheets`) | 38 MB/s | 21.5 MB/s |
| Text documents (`docs`) | 37 MB/s | 16 MB/s |
| PPT | 113 MB/s | 67 MB/s |
| FODP | 33 MB/s | 22 MB/s |
| Keynote | 193 MB/s | 128 MB/s |

The median document of `docs` takes 0.36 ms to read and 0.52 ms to convert.

### In the viewer

The converters are the wasm modules `exav_viewer_sheets`, `exav_viewer_slides`
and `exav_viewer_docs` (sizes on the [viewer's Integration page](/viewer/integration/#two-kinds-of-files)).
Each is built with a 2 GiB memory cap and imports nothing but wasm-bindgen's
plumbing ([Security](/viewer/security/)).

## Text

Features `text`, `text-pdf` and `text-office`, for a scanner or a search: the
text a reader sees in a document, one entry for every kind that has some. It
is not used by `@exav/viewer`.

```rust
use exav_render::text::visible_text;

let limits = exav_unpack::Limits::default();
let v = visible_text("page.html", b"<p>Click <b>here</b></p>", 1 << 20, &limits).unwrap();
assert_eq!(v.text, "Click here\n");
```

Markdown is read as above. HTML goes through html5gum's tokenizer alone (no
tree), with a sink that keeps the words and drops comments, scripts, styles,
templates and iframes; an image is its `alt`. The XML parts of Word,
PowerPoint, Excel and OpenDocument files (known by their path in the package)
are read by quick-xml, without field codes and deleted text. A DOCX, PPTX or
XLSX package (known by its name or its first part) gives its hyperlinks, each
label joined to the target its `.rels` part gives, and Word's `HYPERLINK`
fields. An email gives its headers (From, Sender, Reply-To, To, Cc, Bcc,
Subject, Date), read by mail-parser with display names and RFC 2047 words
decoded. An IFC model or another STEP file gives the strings of each instance
(names, descriptions, property values) without GlobalIds. DXF and DWG
drawings give their TEXT and MTEXT, attributes with their tags and prompts,
dimension overrides, multileaders' text, and block and layer names. PDF
(`text-pdf`) is read by a copy of
[hayro](https://github.com/LaurenzV/hayro) (see below): each
page is interpreted, its glyphs come with their Unicode, and they are put back
in lines and words from where they sit. In all of them a link is its label
followed by its target, `label (target)`, whatever the target is, and
`Visible::links` lists the pairs whose label is not the target, for a check of
what a link says against where it goes. `text::extract_pdf` also hands each page
to the caller's own drawing device, from the interpretation that makes the text:
`PdfPages` is told the file is open, `PdfDraw` gives a device for a page and is
told what of it was not read (`PageLacks`).

With `text-office` (not a default; it turns on `office`) the legacy and flat
office formats the XML parts do not reach are read too: DOC, XLS, PPT, RTF,
Word 2003 XML, SpreadsheetML 2003, SYLK, the flat OpenDocument files (FODT,
FODS, FODP, FODG), Numbers, Pages and Keynote. Their text comes from the
model the converters above read, without writing an Open XML package first,
and is cut into sections that say where a match is, in `Visible::sections`: a
sheet (`sheet "Budget"`), a slide (`slide 2`), a header or a note. A table row
is a line, its cells apart by tabs.

```rust
use exav_render::text::visible_text;

let limits = exav_unpack::Limits::default();
let v = visible_text("book.xls", &std::fs::read("book.xls")?, 1 << 20, &limits).unwrap();
for (label, range) in &v.sections {
    println!("{label}: {} bytes", range.len()); // sheet "Budget": 123 bytes
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

A compound file is read as an office document only by its extension (`.doc`,
`.dot`, `.xls`, `.xlt`, `.xlw`, `.ppt`, `.pps`, `.pot`), so as not to read an
installer or a message whole to find out. RTF, Word 2003 XML, SpreadsheetML,
flat OpenDocument files and SYLK are told by their first bytes, and the iWork
files by the name (`.key`, `.keynote`, `.numbers`, `.pages`). A document of
those kinds whose text could not be taken out (encrypted, past a limit,
damaged) is never an empty text: `Visible::unreadable` says why, and a scanner
marks the scan incomplete. A compound file that holds several documents (a
Word document, a workbook, a presentation) has the text of each, one after
the other. The speaker notes of a presentation come after their slide
(`notes of slide 2`); the text of animations is left out.

## QR codes

Feature `qr` (not a default): `qr::find` reads the QR codes in an image of any
format `image` decodes, through exav-qr (rqrr vendored without `unsafe`), in
grey, a transparent pixel taken as white. The search is bounded by the image's
pixels, its time, its memory, the finder patterns it finds, the candidate
grids it tries and the codes read (`Limits::max_codes`, `max_finders` and
`max_grids`, `None` for all), and `Found::cut` says when a limit stopped it.
One of the reader's steps copies the whole image for every candidate group of
finder patterns, so exav-qr counts its steps in its own loops, reads the clock
every few thousand of them and returns what it has found when a limit is
reached; it never unwinds for a limit. The memory of the search (the grey
image, the copy for a candidate and the working buffers) is counted against
`max_alloc`, the budget `find` also gives the image decoders. Where panics
unwind, a panic of the reader on a crafted image is caught and reported in
`Found::cut`; the feature builds with `panic = "abort"` too.

`qr::search(name, data, raster, &Settings, &unpack_limits)` is the entry for a
caller that holds its limits as options (`Settings` also has `max_frames`,
`max_draw_ops`, `max_pages` and `max_grid_cells`, and `unpack_limits` is the
`exav_unpack::Limits` that bound what the streams of a PDF decompress to). `name`
is the object's name, and `raster` is `Some` for a PDF image, which
exav-unpack describes (its raw samples, or the CCITT or JBIG2 codec still on
the bytes, `RasterCodec::Jbig2` carrying the globals shared by the images of a
document). It draws each page of a PDF and each layout of a DWG or DXF (feature
`text-pdf`), and each page, sheet or slide of an Office file (features `docx`,
`xlsx` and `pptx`; `office-draw` is all three), and searches it whole, so that
codes made of cells, shapes or cropped pictures are found. A camera RAW file is
searched in the photograph developed from its sensor data; its previews are
members the caller hands over one by one. `qr::wants(name, src, raster)`, with `src` a `ByteSource`, says
whether to read an object at all, from its first 64 bytes and its name. It
returns `Some(Found { payloads, cut, unread })` for any image `wants`
accepts: `cut` is a limit, `unread` an image no setting makes readable (it does
not decode, or a PDF image whose dictionary, color space or predictor is not
read). It is `None` for a file with the signature of BMP, ICO, PNM, DDS, QOI or
a bare JPEG XL codestream and no header of it. Feature `raster` (not a
default; `qr` implies it, and `ccitt` and `jbig2`): `image::from_raster(&Raster,
&[u8], max_alloc)` gives the grey pixels of a PDF image's samples (PNG and
TIFF predictors, undone by exav-unpack's `Predictor::undo`, 1 to 16 bits,
Gray, RGB, CMYK, Indexed, `/Decode`, image masks).

```rust
use exav_render::qr::{Limits, find};

let found = find(&std::fs::read("flyer.png")?, 1 << 28, &Limits::default())?;
for payload in &found.payloads {
    println!("{payload}");
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

The PDF reader is a copy of hayro-syntax in exav-unpack, the scanner's own
parser, with copies of hayro-cmap, hayro-font and hayro-interpret in
exav-render-pdf, edited as exav's own code (safe Rust). A stream that decodes to
more than `--max-object-bytes` is cut, and the page is reported as not
read whole. A panic in it is contained. `text-pdf` is not a default of the
crates that use it because it adds the crates for fonts, curves, colours and
the image decoders.

## PDF pages

The `exav-render` command draws pages of a PDF into PNG files. The
[releases](https://github.com/sylvinus/exav/releases) carry it, as
`exav-render-<tag>-<target>`, or it is built with the `cli` feature:

```sh
cargo install exav-render --features cli --locked

exav-render report.pdf -o page.png                      # the first page
exav-render report.pdf --page 1,4-6 -o page-%d.png      # several pages
exav-render report.pdf --width 1600 -o - > page.png     # to standard output
```

| Option | Meaning |
|---|---|
| `-o`, `--output FILE.png` | The file to write; `-` is standard output (one page). Several pages need `%d` in the name. |
| `--page LIST` | Pages from 1, as `3`, `1,4` or `2-5` (default 1). |
| `--scale N`, `--dpi N`, `--width PIXELS` | The size, one of them (default `--scale 1`, 72 pixels an inch). |
| `--view JSON` | What to draw, as JSON (below); `@FILE` reads it from a file, `-` from standard input. |
| `--fonts DIR` | Fonts to draw with before the built-in ones (`EXAV_FONTS`); for a drawing, after them. |
| `--thumbnail N\|WxH` | A [thumbnail](#thumbnails) in place of the page, of an image too. |
| `--max-font-files N` | Most font files read from the `--fonts` directories, `1000` by default (`EXAV_MAX_FONT_FILES`). |
| `--compression LEVEL` | How hard the PNG files are compressed, from `0` (not at all) to `9` (`EXAV_COMPRESSION`). The default, `1`, takes about 40% less time than `6` for files about 16% larger. The pixels are the same at each. |
| `-f`, `--force` | Overwrite an output file that exists; without it the run is refused. |
| `--passwords-from FILE` | Passwords for an encrypted PDF, one a line (`EXAV_PASSWORDS_FROM`). |

### A view as JSON

`--view` takes the options of [@exav/viewer](/viewer/)'s
`pictures.raster(page, options)`, with the same meanings:

```sh
exav-render report.pdf -o top.png \
  --view '{"region":{"x":0,"y":0,"width":1,"height":0.5},"longEdge":1200}'
```

| Key | Meaning |
|---|---|
| `longEdge`, or `width` and `height` | The size in pixels. One of `width` and `height` alone takes the other from the region's shape. A `longEdge` is brought down to `--max-output-pixels`. |
| `region` | `{"x", "y", "width", "height"}` in fractions of the page, from its top left. The whole page without it. |
| `fit` | With `width` and `height`: `contain` (default) shows more than the region, `cover` less. The picture is never stretched. |
| `use` | `screen` (default), or `print` for what the file means for paper. |
| `background` | A hex colour, `rgb()`, `rgba()` or `transparent` (default white). |
| `pages` | As `--page` takes them, such as `"1-3,7"`. |
| `layers` | Layers to show or hide by name, such as `{"Electricity": false}`. A name on several layers means all of them; one the file does not have is an error. |

A view without a size is drawn at 72 pixels an inch. `--scale`, `--dpi`,
`--width` and `--page` win over the view. An unknown name is an error, and so is one a PDF
has no use for (`layout`, `lineweight`, a camera).

The command holds Arimo, Tinos, Cousine, Exav Sans C (Carlito renamed) and
Caladea (SIL Open Font License), for Latin, Greek and Cyrillic text whose font
the file does not hold. Calibri and Cambria are drawn with Exav Sans C and
Caladea, which have their widths.

`FILE` may be `-` to read standard input. A page is drawn in bands and written
as it is drawn, beside the output, and takes its name once it is whole.

Exit status: 0 every page drawn whole; 2 a page or the file not drawn, or a
usage or IO error; 3 drawn with something missing, each said on stderr with its
page number.

Each limit takes `off`. Its variable is the flag's name with `EXAV_` in front,
as for `exav`, so a value set for the scanner applies here too:

| Flag | Variable | Default | Past it |
|---|---|---|---|
| `--max-output-pixels` | `EXAV_MAX_OUTPUT_PIXELS` | 100000000 | the page is not drawn |
| `--max-picture-pixels` | `EXAV_MAX_PICTURE_PIXELS` | 1000000000 | the picture is left out |
| `--max-object-bytes` | `EXAV_MAX_OBJECT_BYTES` | 256M | the stream is cut |
| `--max-scene-bytes` | `EXAV_MAX_SCENE_BYTES` | 512M | the page is cut |
| `--max-page-secs` | `EXAV_MAX_PAGE_SECS` | 20 | the page is written as far as it got |
| `--max-input-bytes` | `EXAV_MAX_INPUT_BYTES` | 1G | the file is not read |

The command reads untrusted files; run it under the memory and time limits of a
container as well.

In the library (features `draw` and `pdf`), `pdf::load` and `pdf::Document`
give a page as a `draw::Scene`; `draw::draw` draws a part of it and
`draw::draw_bands` a whole page of any size. Only PDF's 14 standard fonts are
built in: text of another font that the file does not hold is drawn with a
substitute or left out.

For a few Windows fonts that a file names and does not hold, text written as
glyph numbers without a map to characters is read by the glyph order of the
font. For SimSun this gives ASCII and some Chinese punctuation, and the page
still says that a font is missing. SimSun-ExtB, NSimSun and other Chinese,
Japanese and Korean fonts are not guessed. The Apple logo (U+F8FF) draws
nothing where no font has it. Any other character no font has is drawn as an
empty box.

A line thinner than a pixel is drawn one pixel wide and paler by its width,
never under three quarters of full strength. A width of 0 and dotted lines keep
full strength. Letters outlined in their own colour, which is how some programs
make bold text, get an outline of at least one pixel, so that the bold shows.

A page that the page tree lists and that cannot be read keeps its number and is
empty. It is said (`the page is lost: the file is damaged`), and the exit status
is 3. A node of the tree that cannot be read takes one such page, whatever it
held.

Overprint is simulated only in a file that claims PDF/X, by the key
`GTS_PDFXVersion` in its information dictionary or its XMP metadata. Elsewhere
it is ignored, as pdf.js and PDFium do.

Where overprint keeps an ink already on the page, the areas concerned are
composited in cyan, magenta, yellow, black and spot inks, and what overprint
changes there is shown through the colour profile of DeviceCMYK. On a page whose
transparency group is in CMYK and that is painted in inks and grays only, the
areas with transparency are composited in inks too. A page with RGB or Lab
colours is composited in RGB, whatever its group says, so that they keep their
colours. Areas drawn in inks take more time and memory. Where they do not fit in
the limits, spot inks are painted in their alternate colour spaces and the page
says so.

## Drawings as PNG

`exav-render` also draws a DWG or DXF, told by its first bytes: model space,
or the paper layout the view names.

```sh
exav-render plan.dwg -o plan.png                        # model space
exav-render plan.dwg --width 4000 -o plan.png
exav-render plan.dwg --view '{"layout":"A3 Plan"}' --dpi 150 -o sheet.png
```

The picture is the one [@exav/viewer](/viewer/) draws: the same tessellation,
line weights and types, hatches, colours against the background, letter shapes
of the fonts and layers off or frozen. `--view` takes its `RasterOptions`:

| Key | Meaning |
|---|---|
| `layout` | A layout's name; model space without it. |
| `region` | `{"x", "y", "width", "height"}` in drawing units, y up. The extents with a margin without it. Text does not count in the extents. |
| `longEdge`, `width`, `height`, `fit` | As for a PDF. |
| `lineweight` | `screen` (default) or `scaled`. |
| `layers` | Layers to show or hide, such as `{"A-GRID":false}`. |
| `background` | As for a PDF. |

Without a size, model space is 2048 pixels on its longer side and a paper
layout is drawn at 72 pixels an inch. `--scale` and `--dpi` are for paper
layouts only, as model space has no physical size.

A font named by the drawing is drawn with Arimo, Tinos or Cousine, whichever
stands for it, and a stroke (SHX) font with stroke letters. `--fonts DIR` gives
fonts for the characters those lack (Chinese, for one); no system font is used.
A character no font has is drawn as a frame and said.

Where the picture differs from the viewer's: a viewer on a system with fonts
for more scripts draws characters the command frames. `--page`
and `--passwords-from` are for PDFs.

The drawings a plan refers to are read from the folder given with `--xrefs DIR`,
and not at all without it. Each is found by the last part of the path the plan
holds, case ignored, and only a file inside that folder is opened. One that is
not there is left out and reported.

The exit status is that of a PDF's: 3 for a drawing drawn with something
missing (a character, an entity type not drawn, an external reference, a custom
object saved without graphics, or anything left out at a limit).

A drawing has these limits, and `--max-output-pixels`, `--max-object-bytes`,
`--max-scene-bytes`, `--max-page-secs` and `--max-input-bytes` as above
(`--max-input-bytes` holds for each drawing read from `--xrefs` too):

| Flag | Variable | Default | Past it |
|---|---|---|---|
| `--max-entities` | `EXAV_MAX_ENTITIES` | 1000000 | the rest is left out |
| `--max-primitives` | `EXAV_MAX_PRIMITIVES` | 8000000 | the rest of the layout is left out |
| `--max-decompressed-bytes` | `EXAV_MAX_DECOMPRESSED_BYTES` | 512M | the file is not drawn |
| `--max-xrefs` | `EXAV_MAX_XREFS` | 64 | the other drawings referred to are not read |

`--max-page-secs` cuts the drawing of the picture, not the reading of the file.
In the library (feature `cad-draw`), `cad::draw::scene` turns a
`dwg::Drawing` into a `draw::Scene`; the caller gives the fonts.

## Thumbnails

`--thumbnail` writes a PNG of an image, the first page of a PDF, the model
space of a DWG or DXF, or the first page of an Office document, told by its
content.

```sh
exav-render photo.jpg --thumbnail 256 -o small.png
exav-render report.pdf --thumbnail 320x180 -o small.png
```

The size is one number, or a box `WxH`. The picture keeps its proportions and
fits inside, with no cropping and no bars: an A4 page asked at `320x180` is
127 by 180 pixels. An image is never enlarged, keeps its transparency and is
turned as its Exif orientation says; pages and drawings are drawn at the final
size on white. It is scaled by averaging the area of each pixel in linear light,
and holds sRGB pixels only, with no metadata. A camera RAW file is shown by its
preview, as above. No other embedded preview is used.

An encrypted PDF is opened with the empty password, then with those of
`--passwords-from`.

Office documents are drawn too: the first page of a Word file, the first sheet
of a workbook from cell A1, the first slide of a presentation. The older and
open formats (DOC, XLS, PPT, RTF, OpenDocument and the others the converters
read) are converted first. A file that one of the passwords opens is drawn.

The [daemon](/scanner/guides/daemon/#thumbnails) makes the same thumbnails with
this code, once it has the verdict.

The other limits of this page apply. `--max-picture-pixels` bounds the image
decoded, `--max-output-pixels` the box, and `--max-page-secs` the whole
thumbnail. A run that makes none says why (`unsupported`, `password`,
`timeout`, `too-large` or `failed`) and exits 2; 3 means something is missing
from the picture. `--view`, `--page`, `--xrefs` and the other size options do
not go with `--thumbnail`.

In the library (feature `thumbnail`):

```rust
use exav_render::thumbnail::{Fonts, Limits, render};

let data = std::fs::read("report.pdf")?;
let limits = Limits::default();
let mut fonts = Fonts::load(&[], &limits)?;
let made = render(&data, "320x180".parse()?, &limits, &mut fonts, &[])?;
std::fs::write("small.png", &made.png)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

| `Limits` field | Default |
|---|---|
| `time` | 10 seconds |
| `max_edge` (a larger box is reduced) | 512 |
| `max_pixels` | 50,000,000 |
| `max_bytes`, `max_scene_bytes`, `max_decompressed_bytes` | 256 MiB each |
| `max_input_bytes` | 1 GiB |
| `max_entities` | 1,000,000 |
| `max_primitives` | 8,000,000 |
| `max_font_files` | 1,000 |

`None` is no limit. Feature `builtin-fonts` builds in the fonts of the command:
Arimo, Tinos and Cousine, and Exav Sans C and Caladea, which have the widths of
Calibri and Cambria (2.7 MB); `Fonts::load` adds those of folders.

## DWG and DXF

Feature `dwg`. DXF, ASCII or binary, from R12 on, is read into the
drawing model below, and the tessellator draws from that model. DWG, from
AutoCAD 2.1 on, is read into the same model. The last file format of both is
the one of AutoCAD 2018, which AutoCAD 2027 still writes.

```rust
use exav_render::dwg::Document;

let doc = Document::parse(&std::fs::read("plan.dwg")?)?;    // DWG or DXF, by its first bytes
for layout in doc.layouts() {
    let drawing = doc.tessellate(Some(&layout.name), Some([255, 255, 255]));
    println!("{}: {} strokes, {} texts", layout.name, drawing.stroke_count(), drawing.text_count());
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

`tessellate` turns one layout into a `Drawing`: interleaved stroke
instances with their lineweight, fill triangles, text records, the layer
table, and tiles for culling, in little-endian buffers a WebGL renderer
uploads as they are. A renderer never sees an entity. Indexed colours
resolve against the background given, as in AutoCAD, so white on a dark
model space is black on paper. Text is laid out here, with the NewStroke
stroke font (CC0) standing in for SHX fonts and the advance widths of the
outline faces the viewer bundles, so it measures the same everywhere.

What is drawn: lines, rays, polylines with their bulges (not their widths), multilines,
arcs, circles, ellipses, splines, helices, points, solids, traces and 3D faces,
solid, pattern and gradient hatches, wipeouts, text, multiline text and
tables, dimensions, leaders and multileaders, blocks with their attributes,
in their linetypes and lineweights, paper layouts through their
viewports, and custom objects (ACAD_PROXY_ENTITY, an application's own
entities such as TArch's walls or Civil 3D's alignments) from the proxy
graphics they were saved with. An external reference is drawn
when the caller has the file it names (`Document::xref_paths` lists the paths,
`Document::attach_xref` binds a file into the references to it, nested ones
included, to a depth of eight); otherwise it is counted in `Drawing`'s
warnings and its path is drawn where it is inserted. Custom objects saved
without graphics are counted too (`proxy_without_graphics`).

A damaged file is meant to be an error, not a panic, a hang or an
allocation of gigabytes: the readers' panics are caught where unwinding is
available, declared sizes and counts are held to what the file can hold, a
layout stops at a budget of eight million strokes and fill vertices
(`SCENE_BUDGET`, or another through `Document::tessellate_within`; what is
left out is counted in `Drawing`'s warnings), and the tests and the `drawing` fuzz
target feed it truncated, bit-flipped and fuzzed files. `@exav/viewer` still
runs it in a worker it stops after two minutes (`timeoutMs`). In a wasm
build with `panic = "abort"` a panic or a failed allocation traps the
instance, and the worker is replaced.

exav-render-cad's `src/formats/dwg/DESIGN.md` explains the buffers, the
coordinate origin kept in `f64` while vertices are `f32`, and the text layout.

### The DXF drawing model

Also behind `dwg`, `cad::read_dxf` reads a DXF file, ASCII or binary, R12 to
2018, into a `Drawing`: the header variables a renderer needs, the layer,
linetype, text style, dimension style and viewport tables, every block with
its entities (model and paper space included), the layouts with their page
setup, and the dictionaries, draw order tables, image and underlay
definitions and multiline and multileader styles. It is written from
Autodesk's DXF reference and reads the file's pairs and
records through [exav-unpack](/unpack/rust/)'s `dxf` module.
`dwg::Document::drawing` gives the model a parsed DWG or DXF was drawn
from.

```rust
let drawing = exav_render::cad::read_dxf(&std::fs::read("plan.dxf")?)?;
for block in &drawing.blocks {
    println!("{}: {} entities", block.name, block.entities.len());
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Angles are in radians, text in UTF-8 (the drawing's code page before 2007,
`\U+` and `\M+` escapes decoded), and an R12 file gets the block records,
handles and layouts it does not have. Every count is bounded by what is left
of the file and by `cad::Limits`; a damaged file gives an error or a partial
drawing with warnings. `cad::to_json` prints the model, which the tests
compare with ezdxf's reading of the same files.

`cad::read_dwg` reads a DWG file, AutoCAD 2.1 to 2018, into the
same model (what the compressed sections of a 2004 to 2018 file may expand
to is bounded by `cad::Limits::max_decompressed_bytes`). A file before R13
is read from its tables and entity records. From R13 on it is read
from the objects [exav-unpack](/unpack/rust/)'s `dwg` module
reads, following the Open Design Specification for .dwg files: the header
variables, the tables, every block with its entities, each type the model
holds read in full (a 2010 and later table's content aside: the table is
drawn from its block), and the objects (layouts, dictionaries, draw order,
image and underlay definitions, multiline and multileader styles, and the
context data of an annotative 2018 MTEXT's columns). The tests compare it,
by handle, with the model the DXF reader gives of the ODA File Converter's
DXF of the same file. `dwg::Document::parse_with` takes the same limits.

Both readers keep, for an entity of a type the model does not read, the
proxy graphics it was saved with (`Unknown::graphics`: the stream's
primitives and the traits between them, ODA specification chapter 29, and
an elliptical arc the specification does not list), and the thumbnail the
drawing was saved with (`Drawing::preview`, PNG or BMP).
`cad::preview` reads that thumbnail without reading the drawing: from where
a DWG's file header points, from the end of an ASCII DXF.

## IFC and STL models

Features `ifc` and `stl`. Both read into one output, `mesh::Scene`:
triangles grouped in batches by class and colour, each element's ranges in
them, positions in `f32` relative to an origin kept in `f64` (a
georeferenced model stays precise), Z up, and the creases and open borders
as outline segments.

```rust
use exav_render::ifc::{read, Limits};

let scene = read(&std::fs::read("house.ifc")?, &Limits::default())?;
for e in &scene.elements {
    println!("#{} {} {:?}", e.id, e.class, e.name);
}
```

`ifc::read` takes IFC2X3, IFC4 and IFC4X3 files (STEP physical files,
ISO 10303-21, indexed in one pass and parsed as the geometry asks), and
meshes each product's body in metres: placements and mapped items with
their transformation operators, extrusions (tapered too) of every profile
type, revolutions, swept disks, sweeps along a directrix, tessellated and
polygonal face sets, faceted B-reps with voids, advanced B-reps (planar,
cylindrical, spherical, toroidal and B-spline faces, each meshed in its
surface's parameters), shell and face based surface models,
bounded planes, CSG primitives, booleans with half-spaces and polygonal
bounded ones, and the openings of `IfcRelVoidsElement` cut out of their
host. Colours come from styled items, else from the element's material or
its type's. Each element has its GlobalId, class, name and containing
spatial element; the spatial tree (project, site, building, storeys) is
`scene.nodes`. It is written from buildingSMART's schemas and
documentation; booleans are binary space partitioning trees of our own.
Every reference is followed to a fixed depth, every curve sampled with a
fixed number of points per turn, a boolean gives up past a fixed amount of
work, and all triangles come out of `Limits::max_triangles`; what is not
drawn is counted in `scene.warnings`. The tests check each kind of
geometry against closed-form volumes and extents, and compare elements
with web-ifc's meshes.

Curved faces, sweeps, alignments, grids and storeys:

- **Faces on curved surfaces.** The boundary of a face on a sphere, a
  torus, a cylinder or a B-spline surface is unrolled into the surface's
  parameters, the polygon it bounds is meshed there (a regular grid when it
  is a rectangle, else its triangles are bisected until a side's midpoint is
  as near the surface as a 32-chord circle's), and the points are those of the
  surface. A sphere's cap (one loop round a pole) is read, so is a band
  between two loops with no seam (some writers leave a tube so); a B-spline
  face is cut by its bounds, their points projected on the surface, and
  holes are holes. A face whose bounds are not on its surface, or whose
  edges do not make a loop, is drawn whole (a B-spline) or flat through its
  edges, and counted in `warnings.unsupported` under its surface's class.
  Points added in the parameters between two samples of an edge are on the
  surface, not on the edge: up to a chord's sag off it, more near a pole.
  There is no cone: no IFC schema has a conical surface (a cone is an
  `IfcSurfaceOfRevolution`, still drawn flat, with the surfaces of linear
  extrusion).
- **Sweeps.** `StartParam` and `EndParam` of `IfcSweptDiskSolid` and the
  directrix-curve swept area solids are read by each curve's published
  parametrisation: the index of a polyline's points, the sum of the
  parametric lengths of a composite curve's segments, an angle in the file's
  unit on a circle, the multiple of the vector on a line, the knot values
  of a B-spline. Parameters beyond the curve are its ends; an end before
  the start sweeps the other way. A curve whose parameters are not published
  (an indexed poly curve with arcs) is swept whole, and counted.
- **Alignments (IFC4X3).** `IfcCompositeCurve` of `IfcCurveSegment`s
  (parents: `IfcLine`, `IfcCircle`, the clothoid and the second, third and
  seventh order polynomial spirals, `IfcPolynomialCurve`; a negative
  segment length runs against the parent's sense) and `IfcGradientCurve`
  (a plan curve and a profile in distance and height) are curves a sweep
  can follow, and `IfcLinearPlacement` without a Cartesian position is
  worked out along its curve (the writer's `CartesianPosition` is used when
  it has one). The alignment's own axis is a curve, which is not drawn.
- **Grid placements.** `IfcGridPlacement` sits at the intersection of its
  two axes (lines, polylines, trimmed curves), offset as
  `IfcVirtualGridIntersection` says, its x axis along the first axis, an
  explicit direction or towards a second intersection. The grid's own axes
  are curves, which are not drawn.
- **Storeys.** `Element::storey` is the building storey an element is in
  (its container's, or the nearest above it in the spatial tree),
  `Node::elevation` a storey's elevation in metres, and a `Batch` holds the
  elements of one storey only (`Batch::storey`), so that a viewer can hide a
  storey by batch. `@exav/viewer` has a `storeys` controller.

Not read yet: `IfcSegmentedReferenceCurve` (cant), offset curves, the sine
and cosine spirals, `IfcSectionedSolidHorizontal`, the design parameters of
`IfcAlignmentSegment`, the parameter curves (`IfcPcurve`) of surface curves.

The evaluation of surfaces and curves is counted as well as the triangles:
a file may cost about twenty million evaluations, past which a face is
drawn flat or left out and counted.

`ifc::open` indexes a file without its geometry and gives a `Props`, whose
`element(id, &limits)` answers for one element its type, materials, property
sets and quantities with their units, within `ifc::PropertyLimits` (256 KiB
of names and values by default, then the lists are cut and say so). Reading
takes far more memory than answering: the viewer reads a file in one worker,
stops it, and opens the file in another.

`stl::read` takes binary and ASCII STL (a binary file whose header begins
with "solid" included), the VisCAM and Materialise facet colours, and
checks a binary file's declared count against its size.

## STEP parts and assemblies

Feature `step`. `step::read` takes AP203, AP214 and AP242 files and gives the
same `mesh::Scene` as `ifc::read`: one element per occurrence of a product
that has a shape, its `class` the path of names in the assembly, its `node`
the assembly that holds it. It reads with IFC's Part 21 reader and meshes with
IFC's faces.

- Solids (`MANIFOLD_SOLID_BREP`, with voids, faceted) and surface models, with
  planar, cylindrical, conical, spherical, toroidal, B-spline, extruded and
  revolved faces.
- Assemblies placed by their representation relationships and by mapped
  items.
- Length and angle units from each representation's context; the output is in
  metres.
- Colours of solids, shells, faces and occurrences.
- Tessellated solids, shells and surface sets (AP242). One that stands for an
  exact shape is left out when that shape is drawn: the one its link names,
  or without a link one of the same part with the same box (within 2%).

Dimensions, tolerances and notes, and wireframes are not drawn:
`warnings.unsupported` counts them. `step::Limits` bounds the
triangles (`max_triangles`) and the occurrences placed (`max_parts`, 100,000;
`usize::MAX` for no limit).

```rust
use exav_render::step::{read, Limits};

let scene = read(&std::fs::read("part.stp")?, &Limits::default())?;
println!("{} parts, {} triangles", scene.elements.len(), scene.triangles());
```

## DICOM

Feature `dicom`. `Dicom::open` reads the data elements of a DICOM file,
`Dicom::frame` decodes one frame of its picture to stored values or RGB,
`Dicom::render` maps it to RGBA through a window, and `Dicom::document` gives
an encapsulated document. `Limits` bounds the inflated data set, the memory of
a frame, the elements read and the elements listed, each `0` for off. A
compression or a layout that is not read is a `Why` that names it. Not made or
checked for diagnosis.

```rust
use exav_render::dicom::{Dicom, Limits};

let file = Dicom::open(std::fs::read("scan.dcm")?, Limits::default())?;
let frame = file.frame(0)?;
let picture = file.render(&frame, 0, None);
println!("{}x{}", picture.width, picture.height);
```

## Electronic invoices

Feature `invoice`. `invoice::read` takes an OASIS UBL 2 `Invoice`,
`CreditNote`, `SelfBilledInvoice`, `SelfBilledCreditNote` or `FreightInvoice`,
a UN/CEFACT Cross Industry Invoice, a ZUGFeRD 1.0 document or a FatturaPA
file, told by the root element and its namespace (`invoice::is_invoice` tells them from the
first bytes), and gives the parts of a readable page: sections of values,
tables and packed files, every value as the file writes it. `unshown` counts
the elements that hold text and are on none of them. The XML is read by
exav-unpack's reader, without DTDs or entities. `Limits` bounds the file
(`max_bytes`, 32 MiB) and the XML tree (`max_memory`, 512 MiB); `0` turns
either off. `Invoice::to_json` is what the viewer draws from.

```rust
use exav_render::invoice::{read, Limits};

let invoice = read(&std::fs::read("invoice.xml")?, &Limits::default())?;
println!("{}", invoice.to_json());
# Ok::<(), Box<dyn std::error::Error>>(())
```

## OBJ, PLY and glTF meshes

Features `obj`, `ply` and `gltf`; `obj::read`, `ply::read` and `gltf::read`
take the bytes and a triangle budget (200,000 in the fuzz targets, 6 million
by default in the viewer) and give a `mesh::Scene` of one batch, with one
element per OBJ group or object, per glTF node that has a mesh, and one for a
PLY. Triangles are not welded; each has the file's normals where it gives
usable ones, else its own. No dependency: glTF's JSON is read by a small
reader of its own.

- **OBJ**: `v` (with `r g b`), `vt`, `vn`, `f` in the `v`, `v/vt`, `v//vn` and
  `v/vt/vn` forms with negative indices, `g`, `o`, continued lines. Materials:
  `mtllib` and `usemtl`, with the libraries (`.mtl`: `Kd`, `d` and `Tr`,
  `map_Kd`) and the images they name given to `obj::read_with` as files, by the
  names the file writes (`obj::libraries` and `obj::images` list them, in
  two rounds: the libraries, then their images). A material gives its faces
  its `Kd` or its `map_Kd` image on the `vt` coordinates, and its opacity; the
  images are held to `TextureLimits` as glTF's are. A library that is not
  given is counted in `warnings.libraries_missing` (when the file uses a
  material), an image that is not in `warnings.textures_unreadable`. Every
  other statement is ignored; lines, points and curves are counted in
  `warnings.unsupported`.
- **PLY**: ASCII and binary in either byte order; `x y z`, `nx ny nz`, byte,
  16-bit or float colours; face lists of any count and index type; other
  elements and properties are skipped by type. A file without faces is a
  point cloud: the scene's `points` (and `point_colors`), counted against a
  limit of their own (`ply::Limits::max_points`), not the triangles'.
- **glTF**: `.gltf` with base64 `data:` buffers and `.glb`; node trees with
  `matrix` or TRS; triangle primitives with 8, 16 or 32-bit indices,
  `POSITION`, `NORMAL`, `COLOR_0`, strides and sparse accessors; the
  material's `baseColorFactor` (linear, converted to sRGB), or the
  `diffuseFactor` of `KHR_materials_pbrSpecularGlossiness` (converted to a
  base colour, metallic and roughness when the material has no texture), plus the
  `emissiveFactor` (times `KHR_materials_emissive_strength`) of a material
  with no emissive texture. A node hidden by `KHR_node_visibility` is left
  out with the nodes below it. A skinned mesh is placed by its joints in the
  pose the file gives them, two sets of four weights a vertex, the mesh node's
  own transform ignored, as the specification says; a skin that names a joint
  which is not a node drops its primitive (`warnings.invalid`). Buffers in
  other files or at a URL are `Error::External`. Triangle strips and fans are
  drawn, the default morph weights are applied, and the instances of
  `EXT_mesh_gpu_instancing` are placed. Points, lines, Draco and meshopt
  primitives are counted as unsupported; a file of which nothing can be drawn
  and that requires an extension not read is `Error::Requires`, which names
  them. Materials are
  read: base colour, emissive, normal, occlusion and metallic-roughness maps
  (PNG, JPEG, WebP, from the file, a `data:` URI or `external_images`), the
  metallic and roughness factors, specular and glossiness textures (the
  renderer converts those texel by texel), `KHR_materials_ior`, `_specular`
  and `_clearcoat`, two texture coordinate sets and `KHR_texture_transform`,
  the alpha modes, `KHR_materials_unlit` and `doubleSided`
  (`Material::double_sided`: a material that is not double sided, the default
  one included, hides the back of its triangles); each image's size is read
  from its header and checked against `TextureLimits` before it is kept
  (`read_with_limits`). Sheen, iridescence, anisotropy and transmission are
  not drawn and are counted in `warnings.materials_simplified`; KTX2 textures
  in `warnings.textures_ktx2`. Animations are ignored.

`mesh::measure(&scene)` (also `scene.stats()`) gives a part's figures: its
area, its volume when every edge is shared by two facets that agree on the
outside, its pieces, and its open, non-manifold and flipped edges, in the
units of its coordinates. Points are welded by their coordinates' bits by a
sort, not a hash, so the work is `n log n` at worst whatever the file; about
8 bytes a corner beyond the scene's own. The viewer asks for them after the
model is drawn. Triangles of no area are not drawn and are kept apart in
`Scene::undrawn`: the figures count them (`Stats::no_area`), and one closes
an edge that a single triangle with an area has (some writers leave such
cracks), else it counts for nothing.

Limits, for files that are hostile: polygons of up to 64 corners are
ear-clipped within 20 million steps in all, the rest are fanned (linear);
a polygon past the budget is cut at it. Coordinates that are not finite or
past 10^12 drop their triangles (`warnings.invalid`). At most 10,000 elements
(later triangles join the last). glTF: nodes nested at most 256 deep, a node
with two parents or a cycle is refused, at most 2 million JSON values and 64
levels of JSON, every accessor and sparse list checked against its view and
buffer in 64-bit arithmetic before anything is allocated, and the triangles
looked at, instances of a mesh included, limited to four times the budget (at
least a million). OBJ and PLY keep the file's axes; glTF is Y up.

## 3MF models

Feature `threemf`; `threemf::read` takes a 3MF package (a ZIP, read by
exav-unpack's package reader) and `threemf::read_model` the XML of one model
part, into the same `mesh::Scene`, with `Scene::unit` the unit the file
states. The XML is read as a stream of events (quick-xml), in place; a DTD is
refused.

- **Core**: the objects the build items reach, their transforms (a mirror
  keeps the faces outward), components, base materials and the unit. A
  component names only an object defined before it, so no file loops (the
  models of old Cura versions, which name later ones, are read with a check
  for loops).
- **Materials extension**: colour groups, a colour per triangle corner; and
  textures (`texture2d`, `texture2dgroup`): an image that is a part of the
  package (PNG, JPEG or WebP), its tile styles and filter, and the
  coordinates a triangle's `p1`, `p2` and `p3` name. The triangles of one
  texture are a batch of their own, with a `mesh::Material` that has the
  image as its base map. An image that is not in the package, is not an
  image or is past a limit is counted in `warnings.textures_unreadable` (or
  the other texture counts), and its triangles are drawn without it.
- **Production extension**: the `p:path` of an item or of a root component
  names an object in another model part, read once by the same reader, its
  unit converted to the root's.
- Left out and counted in `warnings.unsupported`: composite and multi
  properties, slices, beam lattices and the other extensions, support
  objects, and objects of type `other` that a component names (under
  `threemf::OTHER_OBJECT`; one that a build item names is invalid, as the
  specification says). A model of nothing but beam lattices, boolean shapes
  or displacement meshes is `Error::Unsupported`, which names them. A part
  encrypted as the secure content extension says is `Error::Encrypted` for
  the model part, and counted as `encrypted` for another.

Limits: `Limits::max_part_bytes` (the viewer's `maxExtractedBytes`, 512 MiB
by default) is what all the model parts may inflate to together;
`Limits::max_image_bytes` (the viewer's `maxBufferBytes`, 1 GiB) what the
texture parts may, and `Limits::textures` the decoded size, side and count
of the images, as for glTF; the
triangles and vertices of every part share `max_triangles`, and component
visits a work budget of four times it and a million more, where a component
bomb stops.
