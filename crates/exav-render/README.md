# exav-render

Memory-safe decoders that turn a file into something to draw. The library
behind [`@exav/viewer`](../exav-viewer) and the decoding half of
[`exav-imagehash`](../exav-imagehash).

- **Images** (`image`, default): PNG, GIF, JPEG, TIFF, BMP, WebP, ICO,
  PNM, QOI, DDS, farbfeld and Radiance HDR, into the samples the decoder
  produced (`Pixels`), or RGBA8 for display. The decoders are the versions
  libclamav 1.5.4 links, so exav-imagehash hashes exactly the pixels
  `sigtool --fuzzy-img` does. JPEG and TIFF go through `src/image_codecs/`
  of exav-render-shared,
  the `image` crate's own decoders over exav-unpack's copy of zune-jpeg (JPEG)
  and zune-jpeg built without its SIMD code, its only `unsafe` (TIFF); see the
  README there. A JPEG is shown with libjpeg's rounding and hashed with the one
  the hashes of ClamAV's databases have. JPEG 2000 and JBIG2
  files too (`jp2`, `jbig2`, default), through hayro-jpeg2000 and
  hayro-jbig2 built without their SIMD code (libclamav decodes neither;
  exav-imagehash hashes them like the others). JPEG XL (`jxl`, not a
  default) goes through zenjxl-decoder, a fork of the libjxl team's jxl-rs
  that is `forbid(unsafe_code)`, built without its SIMD: the first frame, as
  8-bit grey or RGBA, within the caller's memory budget.
- **Colour profiles** (`icc`, default): `decode_any` and RAW previews give
  sRGB for a TIFF, BMP, JPEG 2000 or JPEG XL that carries a profile or names
  another colour space, read by exav-unpack's `icc` module (moxcms). `decode`,
  which hashes, applies none. PNG, JPEG, WebP, ICO and the other formats are
  given as stored, a PNG's `iCCP`, `gAMA` and `cHRM` included.
- **Camera RAW files** (`raw`, default): the largest JPEG or RGB preview a
  RAW file embeds, as 8-bit pixels with the Exif orientation applied
  (`image::raw`, and `decode_any`). DNG, Canon CR2, CR3 and CRW, Nikon NEF and
  NRW, Sony ARW, SR2 and SRF, Olympus ORF, Panasonic RW2, RAW and Leica RWL,
  Fujifilm RAF, Pentax PEF, Samsung SRW, Hasselblad 3FR, Phase One IIQ, Sigma
  X3F, Kodak, Epson, Mamiya and Leaf, told by their bytes, not their names: a
  plain TIFF is not one of them and the TIFF decoder reads it. When the
  largest preview is a thumbnail (under 1024 pixels on its longer side) or
  there is none, the picture is developed from the sensor data at half its
  size (`image::raw::develop` does it whatever the previews are): the
  linearization table, black and white levels, white balance, the colour
  matrix to sRGB and the sRGB curve, with each 2 by 2 cell of the colour filter
  array (3 by 3 for X-Trans) as one pixel. A DNG also has its opcode lists,
  black level deltas, stated exposure and profile tone curve applied
  (`Info::uncorrected` says when a mandatory opcode was not). A picture whose
  file states no tone curve takes a standard contrast curve. Read: DNG (uncompressed or lossless
  JPEG, strips or tiles, colour filter array or linear raw; lossy DNG as
  8-bit JPEG tiles; not JPEG XL DNG), Canon CR2, Minolta MRW, Olympus ORF and Nikon NEF and other TIFF/EP
  files of uncompressed samples, Fujifilm RAF of uncompressed X-Trans samples.
  Another file that holds no preview (CR3 and the compressed layouts) is
  `Error::NoPreview`. The previews come from the tags TIFF 6.0 and DNG
  define, and from a search of the file for the JPEG streams the makers keep
  elsewhere. The previews are found by exav-unpack's reader (`exav_unpack::raw`),
  which the scanner lists the same previews with, as members of the file; this
  crate decodes the largest or develops the sensor. Written from the public
  specifications and from sample files read with tools of our own, see
  `raw.rs` there.
- **PDF pages** (`draw`, `pdf`, not defaults): a page read by a copy of hayro
  (in exav-render-pdf, its parser in exav-unpack) into a list of drawing operations
  (`pdf::Document`), drawn into
  pixels by vello_cpu (`draw::draw` for a part of a page, `draw::draw_bands`
  for a whole page of any size). What a page cannot show is listed with the
  pixels. The `exav-render` command (feature `cli`) writes pages as PNG files:
  `cargo install exav-render --features cli --locked`, then
  `exav-render file.pdf -o page.png`. Encrypted files open with their password.
  It draws a DWG or DXF too, as the viewer does. `--view` can show or hide
  layers by name, of a PDF or a drawing: `'{"layers": {"Electricity": false}}'`.
  `--xrefs DIR` draws the external references of a drawing from the files of
  that folder, found by the last part of the path the drawing wrote; nothing
  outside it is read, and `--max-xrefs` bounds how many are (default 64).
  `pdf_model` (`pdf` or `text-pdf`) reads what a PDF says about itself as
  data: links, outline, page labels, layers, notes, form fields, the
  structure tree and document properties.
- **Thumbnails** (`thumbnail`, not a default): a small PNG of an image, a
  camera RAW file, a PDF's or an Office document's first page or a DWG or DXF
  drawing that fits in a box, within limits on time and memory
  (`thumbnail::render`). The command writes one with `--thumbnail 320x180`.
  Feature `builtin-fonts` builds in the command's fonts.
- **Markdown** (`markdown`, not a default): CommonMark with tables and
  strikethrough, read by pulldown-cmark (without its `html` and `simd`
  features: `forbid(unsafe_code)`) into a tree of blocks and inlines, as
  data. Raw HTML is text, an image is its alt text, a link is kept only for
  an absolute http, https or mailto address; nesting, columns and nodes are
  bounded. `Document::to_json` is the shape @exav/viewer's page reads.
- **The text of a document** (`text`, `text-pdf`, `text-office`; not used by
  the viewer): `text::visible_text` gives the words a reader sees, for a
  scanner or a search: Markdown, HTML, the XML parts of Office and
  OpenDocument files, DWG and DXF, PDF (`text-pdf`, through hayro) and, with
  `text-office`, DOC, XLS, PPT, RTF, Word 2003 XML, SpreadsheetML 2003, SYLK,
  the flat OpenDocument files, Numbers, Pages and Keynote, taken from what
  the office converters read, in sections (a sheet, a slide). A link is its
  label then its target. A document of those kinds whose text could not be
  taken out says so in `Visible::unreadable`.
- **DWG and DXF** (`dwg`): read into the drawing model below and
  tessellated into GPU-ready buffers: strokes with their lineweight, fills,
  text runs, layers and layouts. See `src/formats/dwg/` in exav-render-cad.
- **DXF drawing model** (`dwg`): `cad::read_dxf` reads ASCII and binary DXF,
  R12 to 2018, into a model of the drawing (header, tables, blocks with
  their entities, layouts, the objects drawing depends on), from the pairs
  and records `exav_unpack::dxf` gives. Written from the DXF reference and
  checked against ezdxf. `cad::read_dwg` reads DWG, AutoCAD 2.1 to 2018,
  into the same model (objects included, from `exav_unpack::dwg`, from R13
  on), checked against the DXF reader's reading of the ODA File Converter's
  DXF of each file. Custom objects keep the proxy
  graphics they were saved with, which the tessellator draws, and the model
  carries the drawing's thumbnail (`cad::preview` reads it alone). See
  `src/formats/cad/` in exav-render-cad.

- **IFC and STL models** (`ifc`, `stl`): IFC2X3, IFC4 and IFC4X3 files,
  and binary or ASCII STL, into triangle meshes ready for a GPU
  (`mesh::Scene`): batches by class and colour, each element's ranges, its
  GlobalId, class, name and storey, the spatial tree. Written from
  buildingSMART's schemas and documentation, booleans and openings
  included. See `src/formats/ifc/` in exav-render-cad. STEP parts and assemblies (`step`:
  AP203, AP214, AP242; solids and surface models, placed, coloured and
  named) read and mesh with the same code (`src/formats/part21.rs` in exav-render-cad,
  `src/formats/brep/`). See `src/formats/step/`. Electronic invoices
  (`invoice`: UBL, Cross Industry Invoice, ZUGFeRD 1.0, FatturaPA) are read into the
  values a page shows, as the file writes them. See `src/formats/invoice/`.
  DICOM files (`dicom`: frames with window and level, data elements,
  encapsulated documents) are not for diagnosis. See `src/formats/dicom/`.
  Wavefront OBJ (`obj`), Stanford PLY (`ply`) and glTF 2.0 with GLB (`gltf`,
  with an in-tree JSON reader and no dependency) read into the same meshes,
  never opening another file: the buffers, material libraries and images of
  an OBJ or glTF are given to the reader. So does 3MF (`threemf`): the package is read by exav-unpack's
  package reader and the model's XML as a stream (quick-xml), from the build
  items with their transforms, components, base material and colour group
  colours, the textures of the package, the
  model's `unit` (`Scene::unit`) and the other model parts that the
  production extension's `path` names (slicers write their objects there);
  the rest of the extensions are left out and counted. An IFC
  file opened with `ifc::open` is kept, indexed, in a `Props` that says
  what the file holds of one element (its type, materials, property sets and
  quantities, within a byte limit) without reading its geometry.
  B-rep faces on spheres, tori, cylinders and B-spline surfaces are meshed
  in their surface's parameters (B-spline faces cut by their bounds),
  sweeps honour their start and end parameters, IFC4X3 curve segments
  (lines, circles, clothoids and the other spirals, polynomials), gradient
  curves and linear placements along them are evaluated, grid placements
  sit at their grid intersections, and each element and batch has its
  building storey (`Element::storey`, `Batch::storey`, `Node::elevation`).
  What is not drawn yet is on exav.org's exav-render page.

- **Word, Excel and PowerPoint pages**: DOCX, XLSX and PPTX files are drawn by
  [exav-render-docx](../exav-render-docx),
  [exav-render-xlsx](../exav-render-xlsx) and
  [exav-render-pptx](../exav-render-pptx), a changed, render-only copy of the
  drawing part of [BetterOffice](https://github.com/openooxml/betteroffice)
  (Apache-2.0), here and behind `@exav/viewer`. A feature a format (`docx`, `xlsx`, `pptx`;
  `office-draw` is all three), none a default; `thumbnail` and the command take
  all three.
- **Older and open office documents** (`office-sheets`, `office-slides`,
  `office-docs`, or `office` for the three; not defaults): converted to the
  DOCX, XLSX or PPTX that the Office engine draws. A
  conversion is bounded by `Limits` (input, cells, slides, paragraphs,
  memory, each decompressed part) and fails with `Error::TooLarge` rather
  than convert part of a document. Nothing is recalculated and no macro runs.
  - **Spreadsheets** (`sheets`, to XLSX): Excel 2.x to 2003 (BIFF2 to BIFF8,
    a lenient compound file reader, default-password encryption), ODS, FODS
    and OTS, Apple Numbers (Numbers 3 and later, and '08 and '09), and the
    text formats Excel opens from a .xls file: XML Spreadsheet 2003, HTML
    tables and SYLK. Values, formulas as text with their cached results,
    styles and number formats, merges, conditional formats, validations,
    comments, links, pictures, shapes and charts.
  - **CSV and TSV** (`office-csv`, `sheets::convert_csv`, to XLSX of one
    sheet of text cells): the encoding is exav-unpack's rule for text files
    (a UTF-16 byte-order mark, else UTF-8 when valid, else windows-1252),
    the separator the comma, semicolon or tab that cuts the first rows into
    the same number of fields. With that feature alone only the XLSX writer
    is compiled, none of the workbook readers.
  - **Presentations** (`slides`, to PPTX): PowerPoint 95 and 97 to 2003
    (2 to 4 are recognised and reported as unsupported), ODP, FODP and OTP,
    and Apple Keynote in every version. Masters, placeholders, styles,
    shapes and their geometry, text, pictures, tables and charts, every
    property resolved in the PPTX written. `convert_first` converts the first
    slides only, `convert_first_from` reads a package part by part from any
    `Read + Seek` source. Drawings too, a page to a slide in the pages'
    largest size: ODG, OTG and FODG, and Visio 2013 and later (VSDX, VSDM,
    VSTX, VSTM: shapes through their masters and styles, formulas where a
    master's depend on the instance, geometry rows, splines, text, pictures,
    layers, hyperlinks, the theme's colours; the binary .vsd and the Visio
    2003 XML .vdx are not read).
  - **Text documents** (`docs`, to DOCX): Word 6 to 2003, ODT, OTT and FODT,
    RTF, Word 2003 XML and Apple Pages (text, page size and margins). Styles
    stay styles; sections with headers and footers, lists, tables, notes,
    comments, fields, pictures and OfficeArt shapes.
  - Encrypted files are refused. Fuzzed by the `sheets_*`, `slides_*` and
    `docs_*` targets (docs/FUZZING.md). See NOTICE for the specifications
    and data they are written from.

The crate is `forbid(unsafe_code)`.

Parts of it are crates of their own, re-exported here:
[exav-render-shared](../exav-render-shared) (the scene, its rasterizer and the
image decoders), [exav-render-pdf](../exav-render-pdf) (the PDF renderer) and
[exav-render-cad](../exav-render-cad) (the drawing and model readers).

```rust
use exav_render::image::{decode_any, DECODE_MAX};

let bytes = std::fs::read("scan.tiff")?;
let pixels = decode_any(&bytes, 64 << 20)?; // at most 64 MiB of pixels
let rgba = pixels.to_rgba8();
# Ok::<(), Box<dyn std::error::Error>>(())
```

```rust,ignore
// With the `office-sheets` feature.
use exav_render::sheets::{convert, Format, Limits};

let xlsx = convert(&bytes, Format::Ods, &Limits::default())?.xlsx;
```

MIT. The vendored decoders and the hayro copies keep their licences
(see `NOTICE` here and in the crates below), and the NewStroke stroke font its
CC0-1.0 dedication.
