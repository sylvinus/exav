# Backlog

Work decided or proposed and deliberately postponed. Gaps exav already
reports (never a silent `Clean`) are in [GAPS.md](GAPS.md); the public roadmap
is on exav.org.

## Search and text

- **exav-grep `--text`**: search the text a viewer would show rather than raw
  bytes. Done: Markdown, HTML, the XML parts of OOXML and ODF files, DWG and DXF
  (TEXT, MTEXT without format codes, attributes, layer and block names, DWG
  hyperlinks, from exav-render's drawing model), PDF text (opt-in `text-pdf`) and, with
  `text-office`, the legacy and flat office formats (DOC, XLS, PPT, RTF, Word
  2003 XML, SpreadsheetML 2003, SYLK, FODT, FODS, FODP, FODG, Numbers, Pages,
  Keynote), located by sheet or slide (`book.xls!text/sheet "Budget"`). To do:
  matches located by page and by entity
  (`plans.zip!a1.dwg!layout "A1"/MTEXT 2F3`).
- **exav-grep `--ocr`**: images (all exav-render formats, fax TIFF and JBIG2
  included) and scanned PDF pages rasterised by hayro, through a pure-Rust OCR
  (`ocrs`, MIT/Apache, on a pure-Rust runtime; model about 10 MB, behind a
  build feature; licence of the weights and quality to check first; Latin
  script first). Page and time budgets; a page that could not be read gives
  exit code 3. Tesseract is C++ and excluded.
- **Pictures stored beside a file's main picture**: the member scans and
  `--qr` reach the picture a file is, the pictures a container hands over (ZIP
  and PDF members), and, since JPEG, TIFF and the camera RAW files are
  containers, the Exif thumbnail and multi-picture index of a JPEG, every
  directory of a TIFF and every preview of a RAW file; the frames of GIF, APNG
  and WebP and the entries of an ICO are read by `--qr` up to
  `--max-qr-frames`. Said and not read (the scan is `PARTIAL`): an inline
  image of a PDF, the frames of a JPEG XL animation and the pages of a JBIG2
  file after the first (the inline images of a PDF are read in a build with
  the PDF text reader). To do: a reader in exav-unpack, whose members are the
  pictures, for each of: the cover pictures of MP3, FLAC and MP4 and the PSD
  thumbnail first; then ICNS, HEIF and AVIF, EMF and WMF, a PE file's icons, a
  font's PNG strikes, `data:` pictures of SVG and RTF `\pict`; and the pictures
  in the second reading of a JPEG that is also an archive (`also_reads_as`).
  HEIF and AVIF need AV1 and HEVC decoders.
- **QR codes in videos**: `--qr` reads every frame of an animated picture, up
  to `--max-qr-frames` (64), each under `--max-qr-millis`; a video's frames
  are not read. It needs H.264, HEVC, VP9 or AV1 decoders (patents, and no AV1
  decoder in safe Rust), and a sampling of frames (one a second, or the key
  frames) with a budget of its own, since a video holds thousands.
- **QR codes in PDF images, what is left**: the PDF reader describes every
  image (`Entry::raster`), and the raw, CCITT and JBIG2 ones (with their
  globals) are read. Said, not read (the scan is `PARTIAL`): the Lab,
  Separation, DeviceN and other color spaces, an Indexed image over 8 bits, an image whose dictionary lacks `/Width`, `/Height`,
  `/BitsPerComponent` or `/ColorSpace`; in a build without the PDF text
  reader, an inline image (`BI ... EI`, in a content stream that is no image:
  not a member, so not read). A JBIG2 page of unknown height with no end of
  stripe segment is not drawn, and said: hayro-jbig2 refuses it. The reader
  (exav-qr)
  checks the deadline, a memory budget and the caps on finder patterns and
  candidate grids in its own loops, so the `qr` feature builds with
  `panic = "abort"` too. There a panic on a crafted image is not contained
  (`catch_unwind` needs unwinding): the panic sites of exav-qr and of
  exav-render's `qr.rs` that image content reaches are removed, but the
  decoders under them (`image`, `png`, `gif`, `bcdec_rs`, hayro's JPEG 2000,
  JBIG2 and CCITT decoders, `zenjxl-decoder`, exav-unpack's RAW and TIFF
  readers, hayro behind `text-pdf`) are not audited for panics.
- **QR codes split over several symbols** (structured append): the text of each
  symbol is matched alone. Joining them, by their place and parity byte, is
  not done.
- **Names exav makes up are matched by `.cdb` signatures**: a member with no name
  of its own, such as the content of an RPM (`payload.cpio.zst`), gets one, and a
  signature on member names can match it, which ClamAV does not do. Mark such
  names and leave them out of the match.
- **QR codes: more PDF color spaces**: read Lab, Separation and DeviceN (their
  tint transform needs PDF functions, types 0, 2, 3 and 4), and the TIFF
  predictor 2, in `exav_render::image::from_raster`; today these images are
  said and not read.
- **QR codes in what a file draws**: the pages of a PDF are read (shapes,
  strokes, glyphs, Type 3 fonts, patterns, inline pictures) in a build with
  the PDF text reader, and so are the layouts of DWG and DXF drawings and the
  pages, sheets and slides of Office files. Not yet: SVG; HTML tables and grids;
  block characters in text, Markdown, HTML and mail; EMF and WMF. The direction is the PDF one: exav-render describes what a file draws
  (filled shapes, or a grid of cells, which `--max-qr-grid-cells` is ready to
  bound) and draws the shapes in grey, exav-qr reads them; a drawing
  not examined makes the scan `PARTIAL`. Two choices to make:
  - SVG: usvg (the tree only, 11 crates, 17 `unsafe`) feeding our rasterizer,
    with our own XML parse first (no DTD, a node limit) and a fuzz target for
    `use`; or resvg (its own rasterizer, 15 crates); or a reader of our own.
    The pick so far: usvg.
  - Codes made of text in HTML mail (block characters, table cells): grids
    from the characters and cell attributes only, or with a CSS colour pass
    (inline styles, `<style>` classes, `bgcolor`; simplecss) so each cell has
    the colour a mail client shows. The pick so far: the colour pass.
- **One drawing path, native and on the web (0.0.5)**: a PDF page is read once
  into a `draw::Scene` that vello_cpu draws, for the viewer, `exav-render` and
  the QR search. DWG and DXF are drawn that way by `exav-render`
  (`formats/cad/draw.rs`) and by WebGL in the viewer (`ts/cad/renderer`), 3D
  models only in the viewer. Next: images to PNG. The direction:
  each format that draws describes it once, in Rust, as a `Scene` (paths,
  fills, strokes, clips, glyph outlines, pictures, transforms), and backends
  take it: pixels natively (the QR search for every such format, a command
  line render, thumbnails), SVG, and the viewer (its WebGL renderer fed the
  same `Scene`, or the native rasterizer built to wasm). It is the path of the
  item above, for every format.
  - **The formats**: PDF, DWG, DXF and Office files are done. Left: SVG, EMF and
    WMF, and the grids of block characters in text and mail.
  - **3D**: the viewer keeps WebGL for turning a model. Natively a model is
    drawn in a few fixed views (along each axis, and facing its largest flat
    faces) with a depth buffer, as polygons into the same `Scene`, so that a
    code modelled as raised modules (a printed tag) is read in the view that
    faces it. A code in a texture is a picture.
  - **The rasterizer**: vello_cpu, in `exav-render`, the viewer, and a scanner
    built with `text-pdf` and `qr` (ten more crates, some with
    `unsafe`). The default build of `exav` has none of it.
  - **The command line, drawings**: `exav-render` draws DWG and DXF. Left: the
    external references of a drawing, right-to-left and shaped scripts, and
    text counted in the extents (text at an edge is cut, as in the viewer).
  - **SVG, later** (pixels for now, decided 23 December): a second reader of
    the `Scene`, for `-o page.svg` and for saving and printing in the viewer.
    Tried with hayro-svg on 13 PDFs: an ordinary page looks the same as the
    pixels and shows in under half a second. Runs of consecutive opaque
    strokes of one style and clip have to become one path: an A0 plan goes from
    289,000 elements, not open within 20 s in Firefox, to 38,000, open in under
    a second in the three browsers. Text as outlines, a run in one path, with
    invisible `<text>` over it; a font written from the outlines would be
    smaller and selectable, but a glyph with no known letter copies wrong.
    Knockout groups are approximate, and bitmap glyphs need a picture a run.
- **One PDF parser: the hayro copies, what is left** (0.0.5): exav reads PDF
  through one parser, a copy of hayro-syntax 0.10.0 in
  `crates/exav-unpack/src/hayro/`, with those of hayro-cmap 0.1.2, hayro-font
  0.6.0 and hayro-interpret 0.10.0 in `crates/exav-render-pdf/src/hayro/`, edited as
  exav's own code (not a `[patch]`, which would not reach `cargo install` or a program
  that takes exav-core from crates.io). The README of each module lists what
  differs from upstream. Left:
  - each hayro release read and merged by hand into the copies;
  - the drawn reading of PDF pages with `qr` alone (one line in the `qr`
    feature of exav-render, exav-core and exav-grep), and the PDF text reader
    as a default.
- **QR codes drawn in PDF pages, what is left**: shadings are drawn, but what
  one paints does not count when the places to read are looked for.
- **QR codes: module size**: exav-qr reads a code at 3 to 4 pixels per module
  and misses many at 1.5 to 2.7; anything that draws a page for it chooses
  its scale from the drawing.
- **QR codes: what is left of the gate**: to treat the pictures in the text of a
  page past `--max-object-bytes` as an image past it is treated. A Targa file
  has no signature, so an object whose first 18 bytes read as a Targa header is
  held whole before the decoder refuses it (none of 113,847 system files did).
- **Visible-text layer for the scanner**: let signatures match a document's
  extracted text (the `--text` extractors), not only its bytes. Done for
  Markdown, HTML, the XML parts of Office and OpenDocument files, drawings,
  (opt-in) PDF and (opt-in, `text-office`) the legacy and flat office
  formats: `text` in exav-core, `exav-grep --text`, through
  `exav_render::text::visible_text`, matched as a text view; a link's label and
  target are in that text, and `--detect phishing` judges them. An office
  document whose text cannot be taken out (encrypted, past a limit, damaged)
  marks the scan incomplete. To do: the text of animations (the converters
  leave it out); PDF text
  as a default (`text-pdf`, off for the crates it adds); making
  `text-office` a default (the readers are the largest of the scan).
  Markdown is known by its extension, and a Markdown file with another name is
  not read; a compound file is read as an office document by its extension
  (`.doc`, `.xls`, `.ppt` and their templates), so as not to read an installer
  whole to find out.
- **A compound file that holds several documents**: the text view reads each
  of them; the viewer opens the one its name asks for. `officeKinds` of the
  sniff module gives all of them, from `exav_unpack::cfb::compound_kinds`, the
  function the text view uses, so a file named `.xls` that holds a Word
  document and no workbook goes to the external converter, not to the
  spreadsheet converter.
- **The lines of a mail that no part holds**: exav-grep searches them as
  `mail.eml!headers`. A message read part by part keeps where each part's body
  lies until the message ends (16 bytes a part, only when the lines are asked
  for). `exav-unpack -l` and `-x` do not list the `headers` members (the
  switch is the library's, set by exav-grep); to decide whether a flag lists
  them.

## Formats

- **WOFF 1.0 fonts**: scan their tables, which are zlib-compressed. WOFF 2.0 is
  read.
- **Text in CAD drawings**: shape it with harfrust and order it with
  unicode-bidi, for Arabic, Hebrew and Indic scripts.
- **STEP, electronic invoices and DICOM in the viewer** (decided 24 December
  2026, for 0.0.5, one after the other):
  - **STEP**: built. Left: dimensions and tolerances; wireframes; a few B-spline
    faces and cylinders that are not meshed, among them faces whose boundary
    lies off their spline surface (4 of NIST's ftc_07); meshes with open edges
    on many files, which then give no volume.
  - **Electronic invoices**: built. Left: FatturaPA simplified; the CII extended
    profile and ZUGFeRD 1.0, whose fields past EN 16931 are counted and not shown; a file attached to a line is counted,
    not listed; the charges of a line and its sub-lines are one run of small
    text, for the reader to give in groups.
  - **DICOM**: built. Left, each named on the page when a file has it: JPEG-LS,
    HTJ2K, 12-bit lossy JPEG and video; overlays. Colour profiles are not
    applied, and the page does not say so.
- **What bounded detection does not look at.** Detection reads the first
  4 MiB, the end, and the places a structure names: the 1 MiB after a PE's
  image or an ELF's last segment or section, the `SCRIPT` and `CABINET`
  resources, Inno Setup's loader table. Left: an archive more than 1 MiB
  after the image; the compound file (MSI) around an archive found there, when
  it starts neither in the first 4 MiB nor at the end of the image; the
  `SCRIPT` resource of an AutoIt version without the
  marker detection types it by; a self-extractor that keeps its archive in a
  resource of another name.
- **The formats page, what is left**: 39 formats have no file in the
  repository the detection test can run, so only their magic is checked
  (those not in its `FIXTURES` table); 42 have no specification link (no public document, or
  only their source); the links to the Library of Congress for DNG, TIFF and
  SWF, to libyal for GPT and to ECMA TR/112 for UDF stand in for the owners'
  documents, whose sites refused an automated check.
- **Recognised, not opened**: these formats are typed and reported
  `UNSCANNABLE` (`formats/reported.rs`), never clean, and none is extracted.
  By how much each needs:
  - *InstallShield sets* (`data1.hdr` with `dataN.cab`, as members of an MSI
    or as files) are reported, not joined across their files: the files of a
    set whose header is a separate file are not scanned.
  - *StuffIt* (`.sit`): methods 0, 13, 14 and 15 are read by the `stuffit`
    crate (Apache-2.0 or MIT, which names The Unarchiver as its reference: its
    provenance has to be checked against the rule about sources read). StuffIt
    X (`.sitx`) is not covered by it.
  - *ACE*: `acefile` (BSD-2) documents ACE 1.0 and 2.0 from a 1998 format note
    and two reference tools. There is no valid sample to check a decoder
    against, so it stays reported until one is found.
  - *lrzip*: defined only by GPL source that exav does not read; no
    permissive implementation exists. Stays reported.
- **InstallShield, what is left**: the older plain-text file list and the list
  of wide-text names of a setup executable (seen in the Omada Controller setup)
  are not read. The findings `imphash`, `pe-imphash` and `static-score` are
  printed for an executable that is not an installer or packer only.
- **Python bytecode** of a version past 3.21, or from PyPy, is not typed (the
  magic number table in `formats/pyc.rs`).
- **EROFS fragments**: the tail of a file kept in the packed inode is reported,
  not read; it needs a read at an offset of the (compressed) packed inode.
  Other filesystems worth a reader: XFS, Btrfs and F2FS (larger than any
  here), and squashfs before version 4.
- **PDF object streams, what is left**: the bytecode `pdf_*` object table
  lists the objects of the file by their ` obj` markers, for parity with the
  engine it mirrors: the objects inside object streams have no offset in the
  file and are not in it. A reference by number goes to the last `N G obj` in
  the file, not through the cross-reference table (the scan sees every
  revision and the freed objects too). `pdf_has_encrypt` in the build without
  `decrypt` still reports any file holding the bytes `/Encrypt`. The bytecode PDF object table is built for every PDF when bytecode is
  loaded, before a program is known to run; for a streamed PDF that is a read
  of its own.
- **MHTML** (`.mht`, `.mhtml`): read by the email reader, its parts members
  with their transfer encodings decoded, `CL_TYPE_MHTML` their container type
  when the header block has no mail envelope (a page saved by Blink or IE
  writes `From:` and is typed a mail by that rule). To do: name the members by
  their `Content-Location` or file name, not `email-part-N`; convert a part's
  charset (a UTF-16 HTML part is scanned as its bytes); show the page and its
  parts in the viewer.
- **DWG before AutoCAD 2.1** (AC1.x): not read, neither scanned nor drawn.
- **A VMDK grain's compressed size is not bounded by the grain.** A
  streamOptimized VMDK's marker gives the length of a grain's compressed data,
  and that length is read in full before the grain is refused, up to the
  file's length. Deflate adds only a few bytes per block to what it cannot
  compress, so a bound of two grains would refuse it sooner.

## Large files and memory

What a scan holds does not grow with a file's size for most inputs
([Streaming & memory](https://exav.org/scanner/concepts/streaming-memory/)).
What is left, most worth doing first.

**Tabled for 0.0.4: no scan holds a whole object.** The aim is that a file
of any size is scanned in bounded memory, with no check skipped for being large
and no format opened only if it fits. What still holds a whole object, in the
order to take it:

1. One forward pass over a file past the limit, the members that spill, and
   HTTP sources (the next items).
2. The small formats read whole (ARJ, ZOO, ARC, ALZ, EGG, InstallShield Z,
   BinHex, uuencode) and the WIM name tree, each only when someone meets one past
   the limit.

PDF stays on the block cache: its cross-reference table is at the end, and
holding the file is what recovery needs. The `exav-render` converters hold their
document model, bounded by `max_memory`; they are the viewer's, not the
scanner's, and are not part of this aim.

- **The text documents' model per footnote**: a flat ODT of 300,000 one-word
  footnotes takes 2.3 GB of memory (7.6 KB a note) and converts in time that
  grows faster than the notes do, from reading the model rather than from a
  quadratic step: each note's content is its own `Vec<Block>`, and a `Block`
  is 944 bytes. A smaller `Block` (the rare large parts of a paragraph behind
  a pointer) makes such a document, and every large one, cheaper.

- **Word documents of thousands of pages**: pages are drawn 32 at a time, and
  each batch goes over the list of all the pages (`retained_pages_display_list`
  in `exav-render-docx`), so the time grows faster than the pages: 4.2 s for
  5,000 empty pages and 14.5 s for 10,000 in a debug build. This is not counted
  as work. Larger batches in such documents would do it, for more memory.

- **RAR**: a single archive is read in place, keeping only the window, and a
  multi-volume set past `--max-object-bytes` is read across its volumes, and
  so are encrypted archives and RAR5 links. RAR5 output could be drained from
  the window instead of staged (the decoder copies each step to a buffer and
  again to the reader; filters need the buffer). A link to a member of a
  solid group decodes the group again from its start, once per link. A RAR4
  password has no check value, so the first encrypted member is decoded once
  per candidate and once more to be read. A set of many volumes opens them all together and keeps at
  least two blocks of cache for each part: a set of thousands of parts would
  want a pool of open files and a shared cache.
- **PE structure past the limit**: a PE past `--max-object-bytes` is parsed
  from its image (headers and sections up to the end of the last section's
  data, the debug records and the page after each section): layout, section
  hashes, imports, icons, Authenticode (digest streamed), YARA's `pe`, `elf`
  and `dotnet` modules, the bytecode header data. Still `LIMITS-EXCEEDED`: a PE
  whose image is past the limit, and with it the packer check and the run of a
  packer's stub, which maps the image; an AutoIt record or a UPX block past
  the limit. A PE that only looks packed, with no packer named, is
  scanned as it is when it is held, and `LIMITS-EXCEEDED` past the limit: two
  421 MB PEs of the corpus (a 300 KB image and a compressed overlay).
- **Packed executables**: a packer's stub in a PE past the limit sees the
  image as its file, not the overlay. An NSIS LZMA stream whose declared
  dictionary is over the limit is cut there.
- **A self-extractor's payload runs to the end of the file**: the
  `sfx-payload` member of a self-extractor is everything after its stub, so
  what follows its first archive is read twice, in the member and carved
  (59 members for 30 ZIPs one after the other). Cutting the member at
  `archive_len` would change its bytes and its hash.
- **Carving after the members of other executable hosts**: a format typed by
  its magic inside an executable (a disk image, an RPM) and an object a
  signature retypes are not searched after their members. Each needs the
  extent its members cover, as archives and installers have.
- **One forward pass**: carving, the digests, the signature sweep with its
  verification, YARA's patterns and the static model's byte counts are fed
  from one read of an object read through the cache (detection reads only the
  start, the end and the places the structure names). The literals of the
  signatures set aside for an unbounded gap, and those of the hits buffered
  for the logical-signature gate, are searched in the sweep's windows, all in
  one pass over each. Left: the literals a signature looks for before an
  internal anchor far back are searched in one walk after the sweep, since the
  hit that names the range comes after the sweep passed it; the block cache is
  read once more around each replayed hit; a literal that would take more than
  a 32nd of the occurrence memo is searched where it is asked about; the search
  of the literals is a pass over each window of its own (about 0.1 s per
  64 MiB), which a shared sweep would remove; a YARA regexp or hex pattern
  whose atoms are at no known distance from the start of its match is stepped
  byte by byte as the object is read; a regexp
  or hex pattern whose atoms come after the start of its match (a class or a
  wildcard first) is followed from the start of the object, and a greedy
  match that runs to its end is searched again from one byte after its start;
  over a held object such a pattern is searched from byte 0, with the forward
  DFA run again over each match to count it; YARA's `crc32`, `checksum32`,
  `serial_correlation` and `monte_carlo_pi` over all of the object are worked
  out per range, not fed by the read; the deobfuscated script view reads the
  object itself (a pull lexer that unrolls `eval`); the views of an HTML page
  are written to the spill together, up to three times the object; a text
  that `scan_archive` handles (RTF, a message) searches its base64 runs and
  embedded assets by a read of its own, as that step comes before the
  matching core; YARA's `elf` module reads an ELF's image on its own (`Facts` holds only a
  PE's); a packed PE reads its image again after its members when the import
  or static checks run.
- **The block cache's policy**: a sequential run streams through two blocks of
  its own once the cache is full, and the rest is least recently used, in
  constant time per access. Left: pinning the head of the object (detection,
  headers, a ZIP's directory) if a trace shows it evicted.
- **Members without a spill**: a stored member over `--max-object-bytes` is
  scanned where it lies, through its container's block cache; a compressed
  one that no spill takes is decoded again where a read needs it, charged to
  `--max-matcher-bytes` (one source for exav, exav-grep, exav-qr and
  exav-unpack). Left: readers that read a whole object a window at a time
  decode it again for each read-ahead behind the decoder (the engine's sweep
  when it is not the first read, the PE carve search, the regexp followers'
  reads behind the feed, `text_anywhere`'s scattered samples, and the byte
  before the first hit of each late YARA pattern, which the sweep could keep
  when it finds the hit); restart points where a format has them (a deflate
  window every N MiB as zlib's `zran` keeps, bzip2 and xz blocks, zstd frames)
  would make a going back cheap, though a single-stream xz or a solid 7z block
  has none but the start; two decoders are alive during a going back (three if
  a reader reads from inside a pass); a compound file held in memory is read
  whole and its streams past the limit are a limit; the text views of a large
  text member still need a spill file. Spill stays the default.
- **HTTP sources** (`HttpRangeReader`): a large object costs two to five times
  its size in transfer, by how many passes the database makes; `--http-spill`
  pays disk for one transfer. Left: behind a
  proxy from the environment the private-address filter sees only addresses
  written out; a check of the object by its digest, in place of the
  validators, for a server that gives none.
- **Detection reads the end of most objects**: over a ranged source each is a
  request of its own. Every bzip2 and xz file has its last 512 bytes read (a
  DMG whose first block is compressed starts as one), and every object the
  earlier checks do not type pays the DMG and VHD trailers (512 bytes) and the
  search for a ZIP behind a prefix (the last 64 KiB). The place each format is found at is in
  `formats/registry.json` (`detect.at`), checked by `format_registry.rs`.
- **Read whole, rarely large**: ARJ, ZOO, ARC, ALZ, EGG, InstallShield Z,
  BinHex and uuencode. Each needs its own reader to take a source, and none is
  often past the limit.
- **PDF**: not worth it. The file is held (the cross-reference table is at the
  end, and recovery scans the whole of it) and each stream object is decoded one
  at a time under the buffer limit, so streaming would save one object.
- **Compressed files in filesystems past the limit**: a decmpfs file whose
  bytes are in the attribute (inline, at most 64 KiB coded) is one unit, held
  within the buffer limit and reported past it, because the LZVN and LZFSE
  decoders are not resumable; resumable ones would read it as the others are.
  EROFS fragments and the extent-record format are reported, not read. NTFS
  (LZNT1) is read a unit at a time, tested on synthetic volumes only (no
  Windows-made one), as is a `$MFT` in several extents.
- **WIM**: the directory tree (the names) is held whole under the buffer limit;
  without it the files are scanned under the names `wim-resource-N`. LZMS
  resources are reported, not read.
- **IFC geometry**, what is left (listed on the exav-render docs page):
  cones, which no IFC schema has as a surface (`IfcConicalSurface` does not
  exist; a cone is an `IfcSurfaceOfRevolution`, with its sibling
  `IfcSurfaceOfLinearExtrusion` still drawn flat); faces whose loops wind
  round a closed surface in ways other than a sphere's cap or a band of two
  loops (a torus cut at one circle, a tube of three); the pcurves of
  `IfcSurfaceCurve`, which Bentley's samples write wrong; in IFC4X3,
  `IfcSegmentedReferenceCurve` (cant), `IfcOffsetCurveByDistances`, the sine
  and cosine spirals (the published formula uses a length it does not
  define), `IfcSectionedSolidHorizontal` (its profile axes are described
  with `Axis` as the profile's y), and the alignment's business-logic
  segments (`IfcAlignmentSegment` design parameters: the `Axis` curve is
  read instead); the grid's own axes are curves and are not drawn. A parameter
  on an `IfcIndexedPolyCurve` with arcs has no published meaning: its sweep
  takes the whole curve, counted. Some openings leave a skin of no thickness
  over the hole (two coplanar faces back to back; the volume is right):
  removing it needs the neighbouring faces' edges split where it ends.
- **CAB LZX and Quantum** lose the frame being decoded when a cut or damage
  stops it (at most 32 KiB of output). MSZIP and stored blocks keep the part
  of the block decoded before the stop. LZX is decoded by `lzxd`, whose window
  is private and which hands a frame over whole or not at all; the cheapest
  sound route is a vendored copy of it (MIT OR Apache-2.0, about 1,800 lines,
  as the CAB reader itself is) with a call that returns the decoded part of a
  frame. Quantum's decoder reads zeros past its input, so a part of a frame
  would need its own end-of-input check first. An MSZIP block longer than its
  header says ends its folder, and the files after it are reported: cut it to
  its size and go on, as stored blocks are.
- **Inno Setup, what is left**: 7.1.1 and later, which innoextract's pull
  request 210 does not cover (7.1.0 writes 7.0.2's setup data and is read;
  the port takes the pull request's diff only, as its commit messages quote
  Inno Setup's own source); a 6.5
  `Encryption=full` installer is recognised from a crafted one only, no real
  sample was at hand; files in a
  separate `setup-N.bin`; encrypted files opened with the installer's
  password; file names (members are `inno-file-N`). innoextract (zlib
  licence) is the reference; Inno Setup's own source is under a licence exav
  does not read sources under.
- **Cuts inside a codec header** (a UPX file cut inside its first block, an EGG
  LZMA block cut inside its codec header) stay `Unscannable` on purpose: no
  byte of the stream is there to decode, and a packed file with none of its
  content examined is not reported as examined.
- **xz checksum after a full block** counts as damage, because the decoder
  cannot tell whether more blocks follow.
- **UPX on DOS**: a UPX-packed DOS `.exe` is reported `UNSCANNABLE`, not
  unpacked (it needs the 16-bit NRV and LZMA forms and the rebuild of the
  EXE header and relocations); UPX's DOS `.com` and `.sys` forms have no MZ
  header and are not recognised.
- **JBIG2 symbol dictionaries**: exav still refuses a dictionary that declares
  more than eight symbols a byte before decoding it. hayro-jbig2 0.5.0 no
  longer needs that: it stops on exhausted arithmetic data and has
  `memory_limit`, which exav sets, and the 243-byte case (a sample's symbol
  count changed in two bytes) ends on its own in 0.33 s with a peak of
  308 MB under a 512 MiB limit, a count over 1,048,576 at once. The pre-pass
  (`too_many_symbols` in `exav-unpack`'s `jbig2.rs`) can be dropped.
- **Image decode time**, measured on a build with optimisations: JBIG2
  regions decode at about 230 Mpx a second when the data is empty (a few times
  slower on real data), JPEG 2000 at about 50 Mpx a second, and the decode,
  grey conversion and Lanczos resize of a JPEG of 225 by 64,061 pixels (the
  shape of an 805-byte fuzz input) take 0.2 s. A decode is bounded by the
  memory budget (at most `DECODE_MAX`, 512 MiB, for a JBIG2 file's regions and
  for every image through `exav_render::image::decode`, and the same for the
  PDF decoders' regions), but a JBIG2 text region's symbols can be refined to
  any size, so a small damaged one can take minutes. The JBIG2 and JPEG 2000
  decoders stop at the QR deadline and at a PDF page's time limit; in the viewer
  the worker's 60 s timeout stops what is slower. To do: a time limit for the
  rest of `exav_render::image::decode` (`exav-imagehash --formats all`, no
  signature of the scanner's reaches those formats) as a setting.
- **Images scanned faster (0.0.5)**: with a database that has `fuzzy_img#`
  signatures (ClamAV's has 111), the image hash is most of the scan of a photo,
  and 0.0.4 makes its resize and grey conversion faster with the same bits.
  What is left, measured on JPEG and PNG of 0.3 to 26 megapixels:
  - A colour JPEG decoded to YCbCr and made grey in one pass with the decoder's
    integer conversion: 36 ms less at 24.5 megapixels, 5 ms at 3. It touches
    exav-render's JPEG entry; a test against the RGB path keeps the copied
    constants in step with the decoder's version.
  - The hash on a second thread beside the signature search: less wait per
    file (350 to 298 ms at 24.5 megapixels, 94 to 78 ms for a 3 megapixel
    PNG), no more files a second on a daemon whose workers fill the cores. A
    byte source shared between threads avoids copying the bytes.
  - A cache of results in the daemon, keyed by the file's digest, the
    database and the scan options; a result that is not complete is not kept.
    clamd answers a file it has seen in 16 ms; SHA-256 of 6 MB takes 2.6 ms.
  - MD5 and SHA-256 computed beside the search rather than after it (2% of a
    JPEG scan, 6 to 8% of a PNG's). Both databases have hash signatures of any
    size, so every file is digested.
  - JPEG upsampling, a quarter of the decode, does not vectorize in exav's copy
    of zune-jpeg (`exav-unpack/src/zune_jpeg/`), which leaves out the SIMD code:
    rewrite it in safe code that does. A JPEG with a restart marker on each row
    of blocks could also be decoded on several threads.
  - The hash only when a `fuzzy_img#` signature can apply to the object (its
    target type and container). Nothing for ClamAV's database on an image
    that is not in a container: 52 of its 111 have no condition.
  - One pass over an object held in memory for the signature search and
    YARA's atom filter, which each read all the bytes (YARA is 4 to 23% of an
    image scan).
  - The decode buffer reused from one image to the next: clearing new pages
    is 3.5% of a JPEG scan.
  - Research: a hash of a reduced decode (JPEG's DCT scaling) as a first
    filter, the exact hash only near a known one (205 to 70 ms at 24.5
    megapixels). Its distance from the exact hash is bounded by measurement
    only (up to 14 bits seen), so it is not exact.
  - Measured and not taken: zune-png (slower than `png` with fdeflate) and
    jpeg-decoder (10% faster with the hash, another decoder than ClamAV's).
- **Signature load, what is left (0.0.5 profile)**: a plain directory loads in
  7 s on three cores, about 6 s for clamscan. To do: inflate `main.cvd` while
  `daily` is parsed (about 0.9 s, estimate); parse the lines of one file on
  several threads (about 1 s, estimate); give back the 7% of peak memory the
  threads added (most of it is freed memory the allocator keeps).
- **`--build-db` is not reproducible**: the last 1.3 MB of two databases built
  from the same signatures differ, so something there is written in map order.
- **YARA base64 strings** are still compared at every position.
- **clamd listeners set no `TCP_NODELAY`** (the ICAP one does): it would help a
  client that sends its commands without waiting for the answers. Not measured.
- **PowerPoint 2, 3 and 4**: exav-render's `slides` recognises them (Windows, Mac,
  BinHex, `PP40` stream) and reports `unsupported`. Text-only decoding would
  have to come from seven sample files alone; no
  specification exists to check against.
- **PowerPoint 95 pictures, freeforms and arcs**: the reader (`ppt95.rs`) was
  written from one sample and leaves these out; more samples are needed.
- **PowerPoint 95 fuzz seeds**: one seed reaches the PowerPoint 95 reader and
  no file of the fuzz corpus does; seeds with several character and paragraph
  runs would let fuzzing reach its run lists.
- **ODT master pages shared by sections, ids**: the sections that use one
  master page share what its headers and footers made, so a bookmark or a
  comment there is written with the same id in each section's header part.
  ECMA-376 asks a bookmark id to be unique in the document; exav's own reading
  of such a DOCX is fine, Word's is not checked. If a reader refuses it, the
  DOCX writer can give each part its own ids.
- **Office converters, open decisions** (exav-render's `sheets`, `slides` and `docs`):
  - docs converter: commit a small Word 6 fixture for the fuzz seeds and e2e;
    Pages tables, pictures and headers. Which converter goes first is decided
    (Viewer).
  - slides: draw the first slide while the rest converts (needs ranged
    delivery); Keynote
    table borders follow the style (hidden means none); about 20 ODP chart documents differ because of the sheets chart
    writer (axes, legends).
  - The byte cursor, compound file, OfficeArt, ZIP package, XML tree, code
    pages, iWork archive, base64 and the ODF colour, percentage and text
    helpers are shared.
- **Demo examples**: `demo:build` downloads 85 MB (`--offline` copies
  the committed files only; CI and the e2e rig may want it), and a site that
  changes a file breaks the build until its pin is updated (Innerscene's two
  drawings gained a one-line CC0 comment at the top, seen 2026-11-15); the CAD
  files, the ISO and the encrypted archives are not byte-reproducible; the
  sidebar is long and wants collapsible sections; viewer gaps the examples
  showed: Minolta MRW has no preview. No clean sample exists for Pentax PEF,
  Sigma X3F, Phase One IIQ, Hasselblad 3FR, Samsung SRW, Kodak DCR, IWA Pages or a real OBJ.
- **Camera RAW**: the detection rule that makes a TIFF a RAW on a maker's name
  plus a SubIFD or thumbnail (opens old Sony SRF and Nikon scanner NEF); a
  default cap on the preview size in the viewer (today up to about 67 Mpx);
  CR3 previews stored as HEIF, Minolta MRW and Kodak DCR thumbnails. DNG and
  the documented families are developed at half size; what is left: regions
  at 1:1, Hamilton-Adams demosaicing (Malvar-He-Cutler is patented until
  January 2027), DNG's ProfileHueSatMap, ProfileLookTable, ProfileGainTableMap
  and WarpRectilinear2, JPEG XL DNG (the `jxl` decoder
  behind `raw`, 16-bit and float samples) and Deflate DNG, a real Adobe lossy
  DNG to check (subsampled chroma, a CFA layout; the fixtures are built with
  4:4:4 tiles), progressive lossy tiles (a flat one is refused as cut short by
  the minimum of data a tile must hold), the tiles binned while decoded so
  memory is the half-size picture's, dithered 8-bit output; the colour kept in
  maker notes whose layout is only in other readers' tables (Canon ColorData,
  Fuji RAFData, Olympus' second-generation notes); the undocumented or
  compressed layouts one at a time, each with samples and the preview to check
  against (Sony ARW2, ARW1 and its encrypted SR2 block, Nikon compressed NEF
  and its encrypted balance, compressed and 14-bit RAF, SuperCCD, compressed
  ORF, RW2, PEF, SRW, IIQ, 3FR, X3F, CRW, Canon CR3, Nikon's high-efficiency
  RAW; CR3 and Foveon have no usable public description); a QR code read from
  the sensor data (a half-size grey plane).
- **Colour of pictures**: BMP V4/V5 calibrated RGB, Lab profiles in TIFF, DICOM
  profiles and the spot channels of JPEG XL are not applied; exav-render gives a
  PNG's samples as stored, whatever its gAMA, cHRM or iCCP. LogLuv TIFF is not
  read.
- **CAD**: level of detail for large drawings (the potsdam fit frame spends 760
  of 864 ms in strokes), annotative objects (annotation scales per owner and
  viewport), an external file resolver (xrefs, images); 46 DWG oracle
  differences left unexplained (36 MULTILEADER context scales in sample
  0e74f0aa, DWG-only material dictionaries in edf22e18). Picking, entity
  properties and measuring (each stroke's draw order already identifies its
  entity); IMAGE entities drawn from the file tree, as xrefs are; hatches that
  name a standard pattern and carry no lines (a built-in table needs a source
  with a clear licence).
- **DWG and DXF in 3D**: 3DSOLID, REGION and BODY carry isoline wires (ODA
  specification 20.4.41) that are not read; an INSERT with a tilted extrusion
  over a block of 3D geometry is drawn displaced, as the transform stack is
  2D. First draw the wires in plan and put such blocks in place (check that
  AutoCAD 2013 and later files keep the wires), keeping Z and full 4x4
  matrices in the CAD model so that a 3D view of the drawing can be added on
  the model viewer's shared scene module; then that view, with 3DFACE, meshes,
  polyface meshes and proxy shells.
- **PE emulator, Windows calls that do nothing yet**: `RtlUnwind`, vectored and
  top-level exception filters, guard pages, `VirtualQuery` over a whole region.
- **PE emulator, x87**: 80-bit arithmetic, comparisons and `fcmov`.
- **Signatures, differences from ClamAV**: counts of a body with a variable gap
  count starts where ClamAV counts ends; an ignored `.imp` match hides an
  `imphash:` one; a PCRE with `g` on the linear engine can take time in the
  square of the object's size.
- **PE emulator**: the start of the program is reached, or found in memory, in
  256 of the 276 programs of the packer test set. Left: Yoda's Protector (12:
  its exception handlers expect registers that Windows clears before calling
  them, then come anti-debug checks through calls not provided); Eronana (3) and
  TELock (1), which exit early; JDPack (1), which returns to the loader; Amber
  (1, a read fault); RLPack (1: it looks up GDI+ functions by the hash of their
  names, and no list of them under a licence exav can take is known, nor of
  msvcrt's); WinUpack (1: the image is whole, but the jump to the program
  starts from a page the stub wrote, which is read as the program running
  already); 3 WinUpack samples (Cacheset, Contig, DarkNamer) report a start
  at a second-stage stub address, so their member is not the program (the
  corpus test's code comparison shows it; WinUpack is not held to it); the
  corpus test measures one level, so a program packed twice counts as still
  packed there though a scan unpacks both layers; a UPX-packed self-extractor
  (an archive after the image) is read as the self-extractor by exav-unpack,
  so it lists no UPX layer, where the scanner unpacks the stub beside the
  archive (`scan_sfx_stub`; one walk wants the UPX reader to hand over the
  archive after the image, as the other packers' reader now does); ELF UPX
  files are typed without an image end to bound the search for an appended
  archive, as PE ones were; `wsprintfA` formats nothing; FSG is not named by the
  packer table on the corpus's samples (their members are `runtime-`). Next:
  samples of tElock, Obsidium, DxPack, PESpin and WWPack32 from a MalwareBazaar
  hash list labelled by Detect It Easy (files never committed).
- **A whole unpacked image the idle window calls unfinished**: an image is
  complete when the stub wrote every page of the sections it was filling, so
  one whose stub never writes some pages (uninitialised data, a relocation
  section it drops) reads unfinished. No whole image of the packer test set ends
  that way today, so no verdict moves; a second signal that calls them whole
  without calling a stalled stub whole is to be found.
- **PE, from the research of November 2026**: loaders that write the program
  into a second process (a prototype routed by imports, behind a setting,
  measured on real samples before it is kept); 64-bit stubs (after measuring
  the share of 64-bit packed files: 57% of recent MalwareBazaar PE files, and
  UPX, the one packer that matters there, has a static reader); UPX code with its call filter and relocation
  transform undone, as a second member for rules written against the original
  program (the first stays as ClamAV writes it); UPX ELF layouts other than
  x86-64 and AArch64 (ARM, MIPS, PowerPC, RISC-V) untested for lack of
  samples; .NET manifest resources,
  Costura's compressed assemblies among them; PyInstaller executables opened
  down to their `.pyc`; Enigma Virtual Box told apart from Enigma Protector,
  and its bundled files read; Themida's whole-program protection without
  virtualized functions unpacked (public unpackers recover its entry point
  and imports), where it is reported as a virtualizer today. The fixed numbers of the PE code (the icon
  reader's 4,096 entries and 256 directories, names of 512 and 1,024 bytes,
  16,384 imports, 96 sections for carving and the emulator) stay constants.
- **Shipped defaults, from the review of December 2026 (0.0.5)**:
  - The Helm chart sets no memory limit, and each process's
    `--max-total-spill-bytes` is the whole spill volume, so several can
    overfill it. Wanted: a default memory limit, the volume shared among the
    processes, and a render check.
  - The compression ratio limit (1000) stops a member past
    `--max-object-bytes` that is nearly all one byte (a disk image of empty
    space), which ClamAV scans. The choices: 2000, off by default, or the
    ratio only past a size.
  - The memory a scan gets in the pool is (memory − a third − the database
    measured at start) / workers. A larger database lowers the limits at the
    next start, so the same file can be `OK` on one host and
    `LIMITS-EXCEEDED` on another. The direction: every scan gets the command
    line's limits whatever the database, with the workers killed first when
    memory runs out. Measure it in 2 and 4 GB containers first.
  - An ICAP request through the pool costs about 0.4 ms more at 100 KiB, up
    to 9% fewer requests a second at 3 connections, measured with ClamAV's
    database. Profile the hop to the worker and trim it: a kept connection
    per worker, the body in the first write, the timers armed for each job,
    a worker replaced every 1,000 scans.
  - A start from a prebuilt `.exavdb` that scans one file took 0.91 s in
    0.0.4 against 0.83 s in 0.0.3 (median of 15 rounds, ClamAV's database),
    with the same CPU time (0.66 s of user time): the difference is time
    spent waiting. Find where.

## Viewer

- **Sheet tabs**: they take no arrow keys, which their role promises.
- **The last rows of a very long sheet**: browsers limit an element's height, so
  scrolling should stop short of the end from about 890,000 rows in Firefox
  (calculated, not measured). Scale the scroll position.
- **Zoom on slides**: they are always fitted to the view.
- **Chinese, Japanese and Korean fonts in Office files**: fetch only the parts of
  a font that the file needs.
- **Limits of the viewer that are constants**: the size of a split archive put
  together (1 GiB), and the cells, shapes and paragraphs a converted Office
  file may have.
- **`demo/examples/verify-open.mjs` is run by nothing**: run it with the viewer's
  tests, or it goes out of date.
- **A PDF engine of exav's own in the viewer (0.0.5)**, the only one: pdf.js
  is out since 29 December. Left:
  - Slower than pdf.js was: the first page of scans (the module's JPEG decoder has no
    SIMD, the browser's has), pages with many blend modes (vello_cpu), and in
    WebKit the first drawing of a page while the browser still compiles the
    module: to confirm on a Mac.
  - A soft mask shared by many elements of a group that needs its own buffer is
    drawn again for each of them: one with much in it takes the page to its time
    limit.
  - A form drawn many times is held once but read again each time: a car park
    plan of 7.7 million strokes takes 5 s to read.
  - The module's memory is capped at 2 GiB, less than its limits added together
    allow: a page that reaches the cap stops the worker, which is started again,
    rather than being drawn with a gap.
  - The first download is 1.3 MB against 0.4 (brotli). Measured and not taken:
    the JBIG2, JPEG 2000 and fax decoders in a second module (about 70 KB), and
    the font crates built for size (31 KB, their speed not measured).
  - The find does not say when a page's text was only partly read.
  - The muted colour of the status messages is 4.34:1 on the surface, under the
    4.5:1 of WCAG AA.
  - Show the tiles of a page as they arrive; the old picture stays until the
    whole new one is there.
  - `prefetch` in the sandboxed frame does nothing of use in WebKit, which seems
    not to answer such a frame from its cache.
  - The module's drawing limits as options of `pdf()`, and those of a file read
    by ranges: the objects and levels followed for a page (50,000 and 64), the
    size under which a file is read whole (256 KB), the characters a page may
    have drawn with the device's font (8,192).
  - `DefaultGray`, `DefaultRGB` and `DefaultCMYK` are not applied to shadings.
  - Notes and form values without an appearance are written a character at a
    time. Hebrew, Arabic and Persian are put in order and joined; Devanagari and
    the other scripts that need a shaper are drawn unjoined, with the warning.
    A browser could draw such a line whole with the device's font.
  - A character in the device's font is drawn upright in vertical text, without
    its vertical form.
  - A Type 1 font, or one whose `/Subtype` is not known, that embeds a TrueType
    program gets a stand-in.
  - Keep of a picture drawn larger than the page only the part that shows.
  - Slice the drawing of a tile, as the reading of a page is: a tile of a heavy
    page is drawn in one go. One stroke of a very long path is not cut by the
    page time limit either.
  - A coloured Type 3 glyph whose shapes overlap shows them through each other
    under a transparency, as in pdf.js; it should be drawn as one.
  - The output intent of a PDF/X or PDF/A file is not applied, neither to
    DeviceCMYK nor to the colours converted to inks.
- **A PDF with one very large picture ends the tab on iPad Safari (0.0.5)**:
  an A0 plan holding one 8,682 x 10,371 indexed picture (90 megapixels, Flate)
  and about 220,000 drawing operations. pdf.js peaked at 7.4 GB on it. exav's
  engine reads the picture a row at a time and keeps it at the size drawn, with
  no canvas but the page's. Left: a test of the viewer with a generated repro, not this file, a
  PDF with one indexed Flate picture of some 9,000 x 10,000 pixels and a few
  hundred thousand path operations, drawn in WebKit at an iPad's viewport with
  the web process held under a bound.
- **The host and its frame, from a review before 0.0.3**:
  - `maxHighlights` bounds the wire only: the frame's highlight engine keeps
    its own 1,000.
  - An archive's member list is sent whole on every change of its state (three
    times when a member opens): at 100,000 members with long names that is past
    the default `maxWorkPerSecond`.
  - Past `maxListItems`, `maxHighlights` or `maxWarnings` only an archive says
    that its list is cut.
  - A `controllers` message with one value the host refuses is dropped whole.
    The frame fits what it sends to the limits (`fitSnapshot`: names cut, an
    item with an id too long to name back left out); the info counts are
    checked as they are.
  - A `replace` the frame never answers holds every later one: a frame that
    keeps to the protocol answers each, refused ones included. One that waits
    for its password does not.
- **A CAD worker that is replaced** (a crash, the time limit) has no drawing any
  more: the next layout, picture or ground fails until the file is opened
  again. To do: read and parse the file again, with its references.
- **DWG picture export, what it leaves open**: a single viewport of a paper
  layout cannot be addressed (the scene data on the TS side holds no viewport
  transform, clip or frozen-layer list: it needs a viewport table in
  `sheetJson` from the Rust side; model coordinates are reached with
  `layout: ""`); a truncation by `maxPrimitives` is not reported on the
  `Raster`; `rasterTile` cannot be set in the sandboxed frame; DESIGN.md of the
  DWG module has no section on pictures yet.
- **Picture export, what it leaves open**: `controllers.viewport` is
  read-only (a host reads it, changes it and passes it back as `region`); the
  limits (16,384 px a side, 64 Mpx in all) are fixed, not a host option within
  a cap; iOS Safari's smaller canvas ceiling makes a large export fail with
  `too-large`; the exports have been compared with the screen in headless
  Chromium only, not on a real GPU; a replaced document (`session.replace`)
  keeps its zoom only when the new file is delivered the way the first was.
- **3D model pictures, what they leave open**: the IFC outlines are one-pixel
  lines, so at a large output size they are thin next to the model (fat lines
  would scale them); each picture builds its own light probe, lights and
  shaders, a few seconds on a software GPU (a kept renderer between pictures
  would trade that against holding a context); the default tile is 2048 px
  (not 4096) because a multisampled 4096 px tile is about half a gigabyte;
  `lineweight` and `layout` are ignored for a model.
- **Format registry**: `formats/registry.json` is checked against the code
  (`make test-formats`, the viewer's `registry.test.ts`, the scanner's
  `format_registry.rs`), feeds the site's formats page, and generates the
  viewer summary sentence and the viewer's extensions and types
  (`ts/core/formats.generated.ts`, which `formats.ts` builds its matchers
  from; `make test-formats` fails when it is out of date). What the registry
  does not hold stays in `formats.ts`: the matching steps (container types,
  the types an extension answers over), the text kinds' split and which image
  entries the browser draws. The scanner's and the extractor's magic tables
  stay written by hand: they carry offsets, minimum lengths and priorities a
  flat table does not hold, and `make test-formats` catches a disagreement.
- **Archives in the viewer, left out on purpose**: email (`.eml`, `.msg`,
  `.mbox`) and OLE containers, which another reader would open as documents;
  OpenDocument and EPUB, which are documents that happen to be zips; the
  packers and installers (`upx`, `sfx`, `nsis`, `inno`, `pepack`); and the
  formats the engine only recognises (`.ace`, `.sit`). A `.crx` is a zip with
  a header before it, and is not claimed.
- **Preferring the browser's own decoder for JPEG XL**: Safari decodes it and
  Chrome ships it from 155; the viewer's image module decodes every format it
  claims itself, so that a file looks the same everywhere. Drawing it with
  `<img>` where the browser can, as for the formats browsers draw, would spare
  those users the 540 KB the module grew by (1.1 to 1.65 MB).
- **Text previews**: line numbers, a collapsible JSON and XML tree, search in the file, reading only the first
  2 MiB of a URL source (the source reader has no prefix read), per-record
  `.jsonl` formatting, GFM task lists and bare-URL autolinks, and refusing a
  binary file named `x.txt` at detection rather than at open.
- **3D models**, after this cycle's work (shared scene module, materials and
  textures, skins, point clouds, 3MF, part sizes, IFC properties): glTF Draco
  (through `draco-core`, pinned and its decoder read first) and meshopt (a
  decoder from its specification), named as unsupported today; glTF points
  and lines; a model past
  `maxTriangles` shown whole at lower detail rather than cut; OBJ: the
  `map_Kd` options `-s`, `-o` and `-t` (read and ignored), the other maps and
  values (`map_d`, `map_Bump`, `map_Ke`, `Ks`, `Ns`, `Ke`), images looked up
  from the `.mtl`'s own folder, a `usemtl` before its `mtllib`, and the names
  of a large OBJ's libraries found from its beginning without sending the
  whole file to the worker again; glTF's other material extensions
  (transmission and volume, sheen, iridescence, anisotropy), KTX2 textures,
  texture coordinates past the second set, vertex alpha; a glTF shown before its textures are decoded and
  dressed as they arrive; a Playwright spec for glTF textures and for the
  four 3D limits on textures, in page and frame;
  smooth normals for OBJ, PLY and STL, an up-axis switch;
  OFF; point clouds with round points, level of detail and large coordinates
  read from an origin (PLY points are `f32` today);
  STL shading and the unit of its sizes revisited (flat facets and
  millimetres today); section planes, orthographic and standard views, an axis
  gizmo, an edges toggle and fit to selection on the shared module; fast IFC
  picking (an id buffer on the GPU) and 3D measuring; IFC colour maps, texture
  styles and georeference, and large elements kept first past the triangle
  budget; instancing of repeated geometry and progressive display of large
  IFC files (measure first); a model-specific error message in the viewer;
  a settling draw after a damped move (the last frame can be a hair behind
  the camera); the canvases' accessible name translated (it needs a
  translator in `RenderContext`) and saying DWG or DXF instead of CAD; the
  keyboard on the image and PDF canvases, which scroll the page today; glTF
  skins with more than two joint sets; the Part panel for
  section planes and the figures of a section; the side panel at phone width,
  which opened beside the canvas widens the page past the screen (536 pixels
  at 400) where it could cover the canvas; the WebKit run of the Part panel,
  IFC colour and find specs (`playwright.config.ts`); the weld of the part's
  figures by a second coordinate when one pile holds most corners (every
  corner at one coordinate on the longest axis, or crowded near a far
  outlier, makes it one sort of the whole mesh: 288 MB at 6,000,000
  triangles); a triangle of no area along the edge of a real hole closes that
  edge in the count (the part still reads open). 3MF: composite and multi
  properties (a texture inside `multiproperties` included), tile style `none`
  drawn as transparent outside the image, beam lattices, slices and triangle
  sets; part names
  compared without case, as OPC says (a `p:path` naming a part in another case
  is counted missing); a 3MF in the demo's examples (a catalog entry and a
  licence line); the warnings of an empty model (a 3MF whose items all fail
  says only that there is nothing to show). IFC properties: predefined
  property sets, material properties, classifications, documents, layers and
  systems; searching and filtering by property. Drawings' find: a hit's box leaves out the browser's kerning,
  and a run partly cut by a viewport's clip is boxed whole. KTX2 textures and
  animation are not planned. The `mesh` fuzz target is in the nightly
  campaign.
- **wpd for WebP** (halidecx/wpd, BSD-2-Clause): revisit when it is published
  on crates.io with releases; measure its safe build (no assembly) against
  `image-webp` and `dwebp` on a corpus, and its wasm size.
- **`ViewerDialog` for hosts with a form beside the file**: an `aside` and a
  `placeholder` (while a file is chosen), a `title` with no file; the counter,
  arrow keys, download and "open in a tab" are written again by a host that
  keeps its own dialog around `ViewerBody`.
- **Cross-browser e2e, what is left**: a real Safari (Mac, iOS) is to confirm the CAD canvas and
  pictures with `preserveDrawingBuffer` (WebKit's Linux build draws a canvas
  made with `antialias: false` blank without it; Safari on a Mac drew the
  demo's `potsdam.dwg` without it on 2026-11-19). The oldest browsers named in
  the documentation are not in CI.
- **Audio, video and HEIC are told by name and type only**: no detection of the
  scanner's names them; each reader in exav-render could own an `is_x(head)`
  for the sniff module, as PLY, GLB and IFC do.
- **More engines saying `FormatMismatch`**: only the image engine does. PDF
  (streamed by address), archive, text and the Office pages could, where they
  hold the bytes.
- **Package checks for more formats**: `inspect` knows DOCX, XLSX, PPTX, ODT,
  ODS, ODP (parts) and PDF (signature); legacy Office, iWork, EPUB and images
  could report `invalid` or `wrong_type` the same way.
- **Head request overlap**: the host reads the first 64 KiB for the detection
  and again for the delivery of a PDF or archive by ranges; the first could be
  handed to the second.
- **Limits on a ZIP's directory in the sandboxed host**: only the frame checks
  `maxExtractedBytes`, `maxMembers` and `maxCompressionRatio`, after the file
  was delivered; the host could check the end of a file by ranges before it
  hands the file over.
- **Archive naming, what stays in TypeScript**: `decompressedName` (`.tar.gz`
  to `.tar`, `.gz` to nothing) is in `ts/archive/names.ts`; exav-unpack has no
  equivalent, and `Archive.open` receives no file name. `NameKind::Stream` is
  set from `stream_member`.
- **Text pipeline, what stays in TypeScript**: `sanitize`, the line splitting
  of plain text, `clip` and the limits (`ts/text/decode.ts`), and the drawing.
  `text_view` takes the already sanitized text; moving sanitizing means a rule
  shared with the module and a second pass over a 2 MiB string in the worker.
- **CAD glyphs in Rust**: the glyph atlas, SDF, text layout, text resolution
  and fonts (about 1,150 lines of TypeScript), so that MTEXT is placed with the
  same metrics it is wrapped with (`dwg/metrics.rs`; glyphs are placed with the
  browser's advances today). Costs a font parser, a rasterizer and brotli for
  WOFF2, and a CJK fallback; list the crates against an in-tree reader first.
- **The frame's navigation e2e** could cover a 204 answer and a response that
  never ends (routes in `frame.spec.ts`; the ping ends a frame whose new
  document never answers).

## CI

- **Windows and macOS**: no job builds the commands for them before the release
  does, after the crates are published. A `cargo check` for both targets on each
  push would show a break earlier.
- **Long tests, what is left.** The slowest test is exav's
  `a_pool_rechecks_its_signatures_in_a_child_and_reloads_on_an_update`
  (65 s, a wait: `--update-interval-secs` has a floor of 60 s).
  `listeners.rs` mostly waits, so it ends sooner with more test threads than
  cores (104 s with 3, 67 s with 12, on a loaded 3-core machine), and
  `make test-native` runs exav's suites in three passes. A runner that runs
  test binaries side by side (cargo-nextest) took 125 s against 267 s on
  exav and 74 s against 93 s on exav-unpack.
- **Tests that time the work, what is left**: the cost tests count the work
  and bound the count by the input's size (under `cfg(test)`, or in
  exav-unpack through the `work` counts of `_test-util`); where the guard is a
  hash map or a position, the thing looked for is a `Key` whose equality is
  counted in tests. The HTML raw text elements test keeps a wall bound, at 60
  times what it takes, as the work is html5gum's; the other clock assertions
  are hang guards at 20 times or more, or the timeouts the daemon tests exist
  for (the tightest: a health client's idle wait, 1 s against 4 s). The daemon test
  `a_clamd_connection_is_closed_at_the_address_lifetime` found nothing on its
  port for 60 s four times under load. The daemon suites no longer pick ports
  (each server binds port 0 and the test reads the port from its listening
  line), which removed a race a narrowed port range reproduces at once, and a
  wait that gives up now says whether the server exited and what it wrote: if
  that test fails again, read that first.
- **A fuzz target for wrong pictures**: draw one PDF page written two ways (a
  rectangle as `re` and as lines, the same drawing under another scale, content
  inline and in a form, whole and in tiles) and compare the pixels. A fuzzer that
  looks for crashes cannot see a page drawn wrong.
- **Build paths in released files, what is left.** The remap
  (`scripts/build-flags.sh`) and the gate (`scripts/check-build-paths.py`)
  are in place; the release workflow's viewer steps and the Windows and
  cross/musl legs of the remap have not run yet (check the first tag's run).
  pdf.js's worker names a virtual `/home/web_user`: the gate lists it with
  `--except` (release.yml, `scripts/stats.py`). Cargo's `trim-paths` in
  place of the remap once it is stable in the MSRV. The Dockerfile's own
  build, used by the CI smoke test only, is not remapped.
- **A daemon test's one failure under load is not explained.**
  `the_cpu_limit_is_per_job_not_per_worker` (`exav/tests/daemon_client.rs`)
  gives each job `--max-scan-secs 1`, and its first job passed it once under
  a full `make test-native` beside a fuzzing campaign. A job, now of 2 MiB
  rather than 8, uses under 10 ms of CPU in a debug build (measured), so the
  scan itself is not near the limit; what took the second, if it happens
  again, is to be looked at in the worker (its start, the database load).
- **Two browser tests failed once under load**, beside a debug build on a
  three-core machine (2026-11-19), and pass alone in both modes:
  `meshes.spec.ts` "house.obj has the house's thirty triangles" in the frame
  (the 60 s test limit reached while it waits for the picture to settle) and,
  in WebKit, `selection.spec.ts` "visit.pptx, a line dragged across" (the
  next line selected: the drag ran before the layout settled). The GLB of
  the all-files check did the same on 18 November. Two more on 11 December, in
  Chromium beside a full check and the WebKit pass, both passing 5 runs of 5
  alone: `cad.spec.ts` "the glyph page made for a closer view does not stop
  the page" (a pause of 344 ms against its 300) and `headless.spec.ts` "keys
  the document does not use reach the page" (ArrowRight, pressed after a click
  on the PDF's page, never reached the page within 20 s: a key lost, not late;
  to look at is whether the frame can take a click before it passes keys on).
- **`markdown.test.ts` bounds the other inputs' work by a fixed 3 s** each,
  which a loaded host could reach; the long table, the slowest (2.3 s alone),
  is timed against half of it instead.
- **Delete the viewer e2e diagnostics** (`screenshot: "only-on-failure"` in
  `crates/exav-viewer/playwright.config.ts` and the `viewer-e2e-results`
  upload step in `.github/workflows/ci.yml`) once the three PDF tests that
  fail only on the GitHub runner are understood. The zoom test of
  `demo.spec.ts` failed there twice: it measured the page before the sections
  rail opened, when the outline came late, and waits for the rail now, as the
  drag test does (both failed with the outline delayed 3 s, and pass).
- **The release profiles in the binary packages' own manifests**, once cargo
  either stops warning about a profile in a workspace member or copies the
  workspace's profiles into the published package (cargo issue #8264).
  Until then `scripts/release.sh` adds them to the five packages with a
  binary at publish time, so those are published with `--allow-dirty` and
  their `.cargo_vcs_info.json` says `"dirty": true`.

- **`scripts/release.sh` builds the packaged crates with default features only**:
  build `exav-render --features cli` and `exav --features thumbnail` from them too,
  or a file missing from a package shows only after the publish.

## Robustness

- **HTTP refusals (`503 busy`) are not counted in `/metrics`**, as ICAP's and
  clamd's are.
- **An ICO file is not seen as a picture by the scanner**, so it gets no
  `fuzzy_img#` hash: exav-core's engine hands `Format::detect` 16 bytes, and an
  icon's directory needs 22. clamscan does not hash icons either.
- **Thumbnails and `--qr` of very large progressive JPEGs**: decode them at a
  reduced size, as PDF pages do, so that one over about 40 megapixels opens
  under the default limits.
- **Office thumbnails**: look at the deadline inside the reading and the layout
  too, not only between them and each page.
- **Office files, small**: name the fonts asked for in UTF-16 parts and single
  quotes too, say when the links, search or outline of a file are cut, and hold
  the unused parts of a file once instead of twice.
- **JPEGs inside TIFF files** are read by the crate zune-jpeg 0.4, which has no
  time limit: read them with exav's own decoder.
- **Time limits of the drawing engines**: one hatch of a DWG or DXF is not cut by
  `--max-page-secs`. In the viewer, STEP and IFC scenes with repeated records and
  RAW strips that name the same bytes stop only at the worker's time limit, and a
  long `/RoleMap` chain of a PDF is followed again for each element.
- **The last byte of a damaged RAR5 block can differ from unrar's.** In one
  fuzz mutant exav and unrar write the same 38,009 bytes of a member but the
  last: that symbol straddles the end of its block and is decoded partly from
  bits past it, which exav reads as zeros. What unrar reads there is not
  known yet.
- **RAR filters on a block cut by the end of its archive.** RAR5 holds back
  what it decoded behind a filter whose block is not whole, as unrar does: up
  to one filter block of a cut member's last bytes is not scanned. RAR3 holds
  back up to 16 bytes behind an E8 filter the same way. Giving them means
  filtering the partial block (E8 and ARM all but their last unit, delta with
  one channel), a change to how RAR5 drains its output.
- **Compressed files of NTFS, HFS+ and APFS images**: charge what a unit decodes
  to and is not given (up to 64 KiB for each short file).
- **A signature folder that loads short is only counted.** A dangling link, an
  entry that cannot be read and a folder more than 64 levels down are in
  `Scanner::unsupported_count`, printed by `exav -v`; the daemon and a reload
  say nothing, and the reasons are printed nowhere.
- **PCRE: captures inside a lookbehind of variable length.** The regex engine
  tries the shortest length first, PCRE the longest, so a later backreference
  to such a group can read another text.
- **A stored RAR member's CRC with `checksums`.** The in-place reader copies a
  stored member where it lies and does not check its CRC, where the reader
  that held it did.
- **A cut LZMA2 stream (7z, Inno) loses its last bytes.** It is read with
  `SansIo` (the decoder `lzma-rust2` offers without I/O), which does not decode
  the symbols of the last bytes it was given. `Lzma2Reader` of `lzma-rust2`
  0.25 has no deferred errors, as `LzmaReader` has for the other LZMA streams.
- **A ZIP read without its central directory takes a member's short stream
  for a cut.** A member found by its local header whose data runs to the end
  of the file and whose decoder runs out of input there is taken as cut by the
  end of the file, so it passes `exav-unpack -t` with what decoded, nothing
  for a PPMd stream of fewer than 4 bytes (7-Zip: data error; with a central
  directory exav says "PPMd stream truncated"). Nothing is hidden from the
  scan, which scans what is there. The local sizes cannot be trusted as the
  central directory's are, which is why the rule exists; telling the two
  apart is left.
- **XDP, what is left**: the chunk scan finds `<chunk>` without a namespace
  prefix only, and copies a chunk's text before it checks the budget (bounded
  by the input); a UTF-16 XDP is transcoded whole, outside the budget too.
- **XFS and btrfs images**: to open, as the other filesystem images are.
- **NTFS files compressed by Windows (WOF: XPRESS, LZX)** are reported, not read.
- **Not recognised**: Nuitka one-file programs, BitLocker To Go, a PGP block after
  other text.
- **A self-extractor's stub packed by another packer than UPX** is not read a
  second time: the UPX stub is (`scan_sfx_stub`; a stub that does not unpack
  makes the scan `PARTIAL`), the runtime packers `PePacked` reads are not. Under `--clamav-compat` a
  UPX-packed PE32+ is unpacked, stub or not, where clamscan 1.4.3 leaves it
  packed.
- **`read_member` skips a member whose bytes are its container's.** A
  `Container:`-scoped signature cannot fire on that copy. Contrived, and the
  copy is scanned as the container.
- **The saturation sweep leaves JPEG XL out**: exav-render's tests build the
  published zenjxl-decoder 0.3.10, which sizes a section's buffer by the length
  the file declares (a gigabyte for one header). The viewer's copy has
  upstream's fix (`crates/exav-viewer/vendor/zenjxl-decoder/EXAV.md`), as
  release 0.4.0 does; the sweep can take JPEG XL once the workspace builds it.
  The copy calls `AtomicUsize::fetch_update`, which current Rust deprecates
  for `try_update` (two warnings in the viewer's build).
- **Nesting sweeps for the formats with no fixture or no tool here.** The
  `nesting` suites build their documents by hand or with `zip`, `7z`, `tar`,
  `cpio`, `ar`, `mksquashfs`, `genisoimage`, `gcab`, `gzip`, `bzip2`, `xz`,
  `zstd` and `lz4`. A container inside itself is not yet built for LHA, ARJ,
  ZOO, ACE, ALZ, EGG, TNEF, OLE, CHM, DMG, the virtual disks, WIM, NSIS, Inno
  and the packers; the 26-layer chain of `matryoshka` crosses each once.
  `scripts/stack-frames.py --all --min-kib 8` lists the frames that would
  matter for them.
- **A differential oracle for the YARA engine**: yara-x (or libyara) compiled
  into a fuzz target to compare rule results on fuzzed rules and data. The
  existing difftests cover the rule corpora; the fuzzer would reach
  combinations they do not. yara-x pulls wasmtime, so it needs its own fuzz
  workspace.
- **Observe the PE emulator's `[obs]` fields on real Windows**: the TEB, PEB,
  loader-entry and KUSER_SHARED_DATA fields in `crates/exav-pe-emu/src/win.rs`
  that no clean written source gives (tagged `[obs]`; its NOTICE names, for
  each, the API that reports the same value). A small 32-bit program run
  under WoW64 on a Windows evaluation image (on this ARM host, Windows under
  qemu emulation) would compare each field with its API and confirm the
  emulator's layout. The x86 CONTEXT layout `run.rs` builds for exception
  dispatch is unverified too and could be checked the same way.
- **Two names for one machine** (`localhost:p`, `127.0.0.1:p`) are not seen as
  one address by the duplicate check of `--listen` and `--listen-health`; the
  bind reports the port in use.
- **ICAP `lingering_close`** reads up to 4 MiB with the per-read timeout after
  a connection ends by idle timeout.
- **The memory of the ICAP child is outside the pool's sizing.** It holds up to
  `?max-connections=` times `--spill-threshold-bytes` while objects arrive, and
  the start-up division of the host's memory between the workers
  (`--max-process-bytes`) leaves nothing for it; the
  [sizing page](https://exav.org/scanner/guides/sizing/#adding-icap) has the operator take it
  from the workers' share by hand.
- **Names that are not UTF-8, still as text** on the clamd side: the archive
  name in a split set's `(in <set>)` (exav-core takes a set's names as
  `String`; the parts themselves are opened and named by their bytes), a walk
  error's reason, and the client's labels for `--send-as contents|fd`, stdin
  and `EXINSTREAM MULTI`.
- **A bound on the updater's name lookup**: it runs on the calling thread since
  0.0.5, so that no thread is left at a fork, and the 300 s of a fetch do not
  cover it any more; the system's resolver bounds it. The initial fetch in a
  short-lived child killed at a deadline would bound any hang.
- **The bound of the PDF table rebuild as a setting**: it reads a fixed share of
  the file and says what it left.
- **Names an ELF or .NET file refers to many times are copied once per
  reference.** The PE import and export tables are done: a name is read as a
  range of at most 512 bytes (a library's 256; an export's 1,024), copied
  at most 256 bytes (the import hash) or 512 (the YARA module) per function,
  charged to `--max-object-bytes`. The `elf` and `dotnet` modules need the
  same limits on name length and table entries (settings, an incomplete scan
  when hit), or ranges into the object.
- **PE import table, differences kept**: a descriptor with an unreadable
  library name or tables inside its directory marks the scan `UNSCANNABLE`
  where clamscan makes no hash and libyara skips it; delay-load imports are not
  read by the `pe` module.
- **PE headers clamscan refuses**: where clamscan reads no anchors (an optional
  header shorter than its directories, a section table cut short, an entry
  point in no file data), exav still reads `EP+`, `Sn` and `SL`, a superset.
- **One parser for the count limits** (`N` or `off`): five copies read them,
  in exav, exav-grep, exav-unpack's command, exav-pe-emu's command and the
  `pepack_emu` example. The first three can share one in exav-unpack;
  exav-pe-emu's command cannot reach it, so the shared one needs a home every
  command depends on (an always-built module of exav-pe-emu, as `pe` is).
- **A fuzz target for the PE reader alone** (`Pe::read`, `imports::read`,
  `exports::read`, the resource tree), beside the `pe` target that reaches it
  through a scan.
- **Dumps of the x86 emulator whose imports are not rebuilt**: 10 of the 245
  dumps of the packer test set. Four RLPack runs stop before the stub resolves
  its imports, so the address tables hold nothing to rebuild from; five WinUpack
  dumps hold no run of addresses the rebuild sees; one Alienyze dump has no
  table. The rebuilt dump has a `.idata` section the stub's image did not.
- **ClamAV hash signatures on ASPack programs**: a signature that hashes
  clamscan's unpacked ASPack file, or the section of it that holds the imports,
  does not match: ASPack's unbound import values are not in the packed file.
- **Upack programs the emulator does not unpack** (5 of 12 samples): three stop
  at a second-stage jump taken for the entry point, two call through an import
  slot that is not bound.
- **An MZ file with a PE signature whose headers do not parse** is read as not
  a PE (reported by `--detect broken` only).
- **YARA `.len()` on a string variable of `for` or `with`**
  (`for any s in (pe.sections[0].name) : (s.len() > 0)`) is a compile error.
- **YARA `pe` on a file with more than 96 section headers**: yara-x reads at
  most 96 (`pe.number_of_sections` 96 where the header says 259), and only
  those whole in the file; exav gives the header's count. Settled by the
  shared PE reader (U4).
- **YARA `pe` on a file with an optional header under 96 bytes**: yara-x lists
  its sections (10 of 3,625 fuzzed PEs, with an optional header of 1 to 52
  bytes), exav lists none. Settled by the shared PE reader (U4).
- **The exav-core tests without default features** do not pass clippy
  `-D warnings`: unused ZIP writer imports in `tests/suites/import_hash.rs`,
  `nesting.rs` and `size_caps.rs`, left by the move to exav's own writer.
- **YARA `elf.telfhash()` follows a yara-x TLSH quirk**: the first and third
  quartiles stay 0 for about one input in 20, where the TLSH reference gives
  another digest; revisit if yara-x changes it.
- **YARA string operators on module strings are one step each**, whatever
  the length of the string (`math.*` and `hash.*` cost one step per KiB they
  read).
- **A YARA pattern past a million matches** makes the scan `LIMITS-EXCEEDED`
  unless a rule matched, where yara-x keeps the first million and answers.
  The reason names the rule and the pattern. One a rule uses at one offset
  only is looked for there alone, as yara-x does; one used at two offsets
  (`$a at 0 or $a at 2`), counted or unanchored, still reaches it
  (`{ 00 00 }` in a file of zeros). yara-x also anchors a pattern used bare
  beside an `$a at K` that the whole condition needs (`$a and $a at 0`,
  `all of them and $a at 0`), and takes any constant expression as the
  offset; exav anchors only when every use names the offset as a number.
- **`--max-regex-steps` is a count of steps, not time**: on 6,921 corpus
  objects with the full ClamAV database its default moves none to `PARTIAL`
  (462 s against 535 s with `off`). Left: whether a signature whose prefilter
  passes on a 100 MB object is worth a start-position skip (the VM makes one
  backtrack per offset). The budget is per search and per object: a search
  that runs to the default takes about 2.4 s in a release build (`(a+)+\1c`
  on 100 bytes). A budget for the whole scan, or a default scaled to the
  object, is to decide.
- **The JavaScript normaliser still differs from clamscan's** (1.4.3, as a
  black box) on `eval`: clamscan unrolls one level and folds nothing in the
  unrolled text, drops the `;` after the call and the last name or number of
  the text, does not join the strings of an unrolled `eval` with the strings
  around it, and numbers the names declared in the text after the rest of
  the script (exav unrolls to 32 layers and folds inside); on `unescape` of
  an argument that is not one string literal (clamscan loses a `)`); on
  non-ASCII and control bytes outside strings and the `\n`, `\t`, octal and
  `\u{..}` escapes in strings; on the extent of a page's scripts (an HTML
  comment hides the `script` elements in it for clamscan, and the last word
  of a script with no `</script>` is lost); and in the numbering of declared
  names inside a function expression of a large script (pdf.js's worker,
  from its first 16 KB). Renaming as clamscan does costs a minified script
  about a quarter more time (0.49 s to 0.61 s for 1.26 MB). The decoding
  mode (`String.fromCharCode`, `decodeURI`, nested `unescape`) is exav's own.
- **Limits, what is left after the fold**: YARA's stream regexps are built
  once per rule set, sized by the first scan's `--object-cache-bytes`, so a
  library user scanning with two cache sizes gets the first one's; NTFS's
  references followed in an attribute list (65,536) stay a constant;
  exav-unpack's own command has no flag for `--max-bytecode-steps`,
  `--max-kdf-rounds` and `--max-page-links`.
- **Messages inside other files**: ClamAV reads the body of a message that has
  no MIME headers as a message of its own, from its first header-like line;
  exav reads a body as text, and a message inside it when it holds a pair of
  header lines. ClamAV also reads a file's first block of header-like lines as
  the message headers whatever comes later, and the text after the closing
  boundary of a multipart when its boundary opens again.
- **Mail inside unknown binary files**: exav reads a message from inside any
  binary file it has no type for (except PNG, GIF, JPEG, TIFF, BMP); ClamAV
  does not for the types it knows (MP3, Ogg, RIFF, SQLite, PostScript, disk
  images, ...).
- **ARJ headers**: at the start of a file the main header is taken by its shape
  and the header CRC-32s are read through. An archive carved out of another
  file keeps the CRC-32 of its main header and file type 2, so one with a wrong
  CRC-32 behind other bytes is not opened, where ClamAV would open it. A header
  size field a few bytes off, which ClamAV reads past, is not.
- **Codec reach under `--clamav-compat`**: ZIP methods 1, 2, 14, 95, 98, 7z
  BZip2, Deflate and Delta, EGG LZMA, AZO and solid, DMG xz and lzfse, UDF-only
  ISO, RAR5 carving and begin-base64 uuencode are opened under compat and not by
  clamscan; a per-codec switch has to live in the readers.
- **RAR sets**: `join_volumes`, which the wasm package uses, does not say that
  the last volume given names a next one.
- **Reader reasons, what is left**: `MemberMeta::reason_kind` is set for the
  unsupported methods and the size limits; the other reasons (a missing
  decoder, a CRC mismatch) read as damage. About 60 reader texts say
  "scanned", and `Budget`'s "scanned bytes > N" too, where they mean examined.
- **exav-grep's constants**: `READ`, `BINARY_PROBE`, `KIND_PROBE` and the
  stream head could be settings; `looks_binary` repeats 8192.
- **Streamed members told by their end, what is left**: a member decoded as it
  is read and over `--max-object-bytes` is told by its last 4 MiB + 1 KiB once
  read to its end, then decoded again into the spill when it is a container.
  A ZIP directory longer than that behind a prefix, or a check that reads the
  middle, is not told (said not checked). exav-grep searches the raw bytes of
  such a member before its members, so a hit in both is reported twice.
- **A carved ZIP candidate is read several times**: a candidate that is walked
  (a directory or local headers) is read to the end several times by the ZIP
  reader (its backward search for an end record, the local-header overlap check,
  the member names, the base64 search of its text): 32 candidates in a 512 MiB
  object read it 80 times over, against 1.6 for the object alone.
- **Carving's next ZIP entry**: after taking a ZIP candidate, carving leaves
  out a magic exactly where its local header says the next entry starts, the
  entry its walk reads. That place is taken from any header, one the salvage
  would not take included; take it only from a header the salvage takes.

The arithmetic audit (kept outside the repository; its row names are used
below) found about a hundred sites where a header's number is added
to or multiplied by something unchecked. Fixed and tested: the disk-image
formats, the signature engine's gaps, offsets, byte comparisons, PCRE group
references and logic sums, the dotnet, elf and bytecode-PE readers, the
fancy-regex size analysis, the `.Z` and ARC table counters (a `.Z` whose table
filled was lost), LZ4 skippable frames, the ARC, UPX and RAR4 position walks
(32-bit), the delta and audio RAR filters, OLE crypto lengths and spin count,
PDF key sizes, the 7z LZMA2 dictionary, split-ZIP offsets, the TIFF strip,
tile and format counts, DXF group codes, the daemon's scan-time limit and
build-time year, `-A` in exav-grep, exav-imagehash dimensions, the RAR volume
join, the encrypted DMG chunk loop, the 7z coder chain length, the ISO
directory loop, the PE resource node loop, the IFC visit budget, the
`MINSERT` of an empty block, the PDF `find_next_obj` scan, the TIFF tile row
buffer, the PE emulator's `rep` ticks, the bytecode machine's pointer
arithmetic and the 32-bit sums of the ARJ, EGG, UDIF and VBA readers. Fixed
without a test of their own (the input is not practical to build): C14 (HTTP
range end), C15 (`ml.rs` histogram, needs 4 GiB), E1 (x87 infinity store), T5
to T8 (JPEG 2000 palette and size sums), T9 (`strip_count`, which nothing
calls), R13 (zero-column proxy mesh), R7 (IFC trim parameter), `ccitt.rs`
stride, the BCJ2 position (4 GiB of output), the bytecode layout and version
sums, the warning counters (R17, 4 billion of them), the `azo.rs` range-coder
sums and the pin offsets of `engine/pins.rs`. Section 2 of the audit, done
with tests: a truncated CHM listing entry (the CHM came back clean and
silent; the files before it are kept and the damage reported), `.ldb`
expressions nested without limit (a stack overflow), a seek past `u64`, the
`setitimer` seconds, the `.ftm` rule that ended the search, the pillow
resampling weights held for the whole image, the memory amplifications (DWG
object map notes, the InstallShield Z member read through the budget, the
total of RAR5 and RAR4 key derivations, RAR3 PPMd's memory against the buffer
limit, the 7z solid block read once instead of once per member). The rest of
section 2 is done too, with tests: the `as` truncations of the signature
parser (a fixed gap past `u32`, a count past `u32`), the exav-x86 name tables
(a cell that names no mnemonic is no instruction, and every cell of the
generated tables is checked to name one), a stored YARA pattern with a bad
base64 alphabet or no bytes, the `u32` name, anchor and hash tables (a
database of more than 4 GiB of text is refused), the JPEG 2000 palette
planes, the quadratic scans of the DWG linetype, hatch, fill and text code and
of the mesh normals (a window of 256 faces around a vertex) and the IFC
cylinder unrolling, the 7z encrypted block decrypted once per block, and the
PE emulator's open handles, its searches and its module placement.

Open:

- **The sweep's hang limit on wasm32**: the `extreme` suite sets fields to
  fixed large values and to `2^32` or `2^64` minus the field's own position,
  and ARJ's CRCs are made right again after each change. Each walk runs in a
  thread with a 10 s limit, so a sum that wraps to a smaller position and loops
  (the EGG extension walk) is reported as a hang. The wasm32 build has no
  threads: there a walk is timed after it ends, so a real hang stops the run
  instead of failing it.
- **`d.get(off..off + n)` in other spellings**: the 90 sites written as
  `x.get(a..a + b)` now use `crate::bytes::at` (exav-core has its own copy).
  Slices written `d[a..a + b]`, and `get` on a `&str` or a `Vec` of another
  type, were not touched.
- **`clippy::arithmetic_side_effects`**: denied in the disk-image formats
  (vhd, vmdk, qcow2, vhdx, vdisk, volumes, ntfs, wim without its two codecs, the
  filesystem readers, lzo, partition, iso, dmg, udif, udf); the codecs `wim/lzx.rs` and `wim::xpress`
  allow it. The lint is far too noisy for the other decoders (about 2,500
  sites in `exav-unpack`). Extend it file by file as each is cleaned.
- **The wasm32 sweep's samples**: `make test-wasm` runs the `extreme` suite,
  which covers the disk images and one small sample of 28 other containers
  (`extreme.rs`). It finds what a single field set to an extreme reaches in
  those samples; a bug behind a field the sample does not use (a split-volume
  RAR, a spanned ZIP, an encrypted container) needs a sample that uses it.

## Dependencies

- **The site's build**: `npm audit` in `www` reports `css-what` and `domutils`
  (8, through astro's `svgo`); it only concerns the site's build. Both fixes
  (css-what 8.1.0, domutils 4.1) are a new major that css-select 6 does not ask
  for: an npm `overrides` entry, or a newer svgo.
- **Held by the late pass of 0.0.5**, for the next early pass: block-buffer
  0.12.2, sha2 0.11.3, image-webp 0.2.5, anstyle-query 1.1.6 and
  anstyle-wincon 3.0.12 (the reasons are in `dependencies.toml`).
- **An `exav-fonts` crate, if `exav-render` comes close to crates.io's limit**
  (10 MiB for the compressed crate): its built-in fonts, 2.7 MB, would move
  there.
- **The readers of older and open Office formats** (`formats::office`, 73,000
  lines) could leave `exav-render` for a crate of their own
  (`exav-render-convert`): they use almost nothing else of it. Kept there in
  0.0.5.
- **Two faults of the drawing crates**:
  - vello_cpu can lose or add a row of a shape whose steep edge lies within
    rounding of a 4-pixel column boundary (linebender/vello issue 2100). Moving
    such points before each fill made other pages no better, so it stays until
    upstream mends it.
  - kurbo gives NaN for the outline of some stroked curves that turn back on
    themselves, 0.13.2 too. `draw/path.rs` then strokes flattened lines; it can
    go when upstream's outlines are finite.
- **Pillow 13.0.0's pass order**: its `resize()` now runs the vertical pass
  first when the height shrinks by more than twice the width's shrink (12.3.0
  did only past 100 times). exav-imagehash follows 12.3.0; following 13.0.0
  changes the hash of such pictures in rare pixels and means regenerating the
  reference values. Stays on 12.3.0 until a reason to move.
- **UTF-16 text**: a plain text in UTF-16 has no text view, so `Target:7`
  signatures do not see its words, as clamscan's do. A UTF-16 page is read.
- **Phishing databases, the lines exav does not read**: the loader keeps the
  `H:` lines of `.pdb` and `.gdb` files and counts every other kind as
  unsupported signatures. The official `daily.pdb` holds only `H:` lines
  today. Left: name the kinds in the comparison page, count the `.wdb` lines
  that are not read, and read the kinds that are worth it.
- **Encrypted OpenDocument**: try the passwords (the key derivation of ODF part
  2).
- **Outlook data files (PST, OST)**: recognised and reported, no reader.
- **`data:` URIs outside HTML**: those of SVG and script files that are not
  typed as HTML are to be decoded as well.
- **Encrypted ZIP members of every method**: decompress LZMA, PPMd, Deflate64
  and the others after decryption, not only stored and Deflate.
- **ICAP: an early block**: a verdict before the whole object is received,
  once the engine can tell which matches hold whatever follows.
- **Bytecode opcodes without a test of exav's own**: the unit tests run about a
  dozen opcodes; the rest are exercised only by the programs of the official
  database. A small program for each opcode, written for the purpose.
- **wasm-bindgen in step**: 0.2.130 in the root, fuzz and unpack-wasm lock
  files, 0.2.129 (the CLI's) in the viewer and the workflows; the pin says
  they move together. The next early pass.
- **Upstreams to take at the 0.0.5 early pass** (from the first upstream check
  of the release step): zenjxl-decoder 0.4.0 (15 December, 494 commits since
  0.3.10, 151 of them fixes), which holds the conditions of both of the viewer's
  patches, to take once it is two weeks old; Inno Setup's BlackBox installers (5.3.10.1, 5.4.2.1,
  5.5.0.1), which are reported unrecognised; decmpfs types 13 and 14
  (LZBITMAP, which cmpfs 0.1.2 reads), reported today.
- **mail-parser 1.0**: fixes in MIME parameters and boundaries (a `"` inside
  an unquoted value, folded parameter lines) and header limits, but about
  350 more `unsafe` tokens (SIMD kernels, a new UTF-8 crate) and Rust 1.98.
  Whether 0.11.9 reads those inputs as a mail client does decides it.
- **walkdir 3**: a rewrite that holds against symlinks swapped during a
  walk, with 81 `unsafe` tokens and new dependencies; stays on 2.5 unless
  the shared walker is rewritten anyway.
- **Audited `unsafe`, and a `simd` feature (0.0.5)**: a class of dependency
  whose `unsafe` is audited, recorded in `docs/dependencies.toml` beside the
  pins, switches and vendored copies (crate, exact version, its sites, how
  they were checked: a reason for each site, compile-time assertions where
  the fact is a layout, Miri over its own tests where Miri runs it), pinned
  with `=` so that a new release is a review of its diff, which
  `scripts/deps-review.py` flags. The raw `unsafe` counts stay reported
  everywhere; the target becomes zero unaudited `unsafe` in exav-core's tree.
  First crate: fearless_simd (99 `unsafe` tokens as the script counts them,
  in 1.3.0 and 1.4.0: the CPU feature tokens taken after their run-time or compile-time
  check, the `SimdPod` casts, the per-architecture wrappers; its wasm level
  has none), which the hayro renderer's vello_cpu is built on, and which the
  PDF text builds already compile (1.2.0, through hayro-jbig2). Rust as of
  December 2026 does not take it to zero: `#[target_feature]` functions are
  safe since 1.86 and most `core::arch` intrinsics since 1.87, but calling a
  target-feature function from a plain one needs `unsafe` on every
  architecture but wasm32, even after run-time detection; struct target
  features (RFC 3525) are not implemented; safe transmute (`TransmuteFrom`)
  is unstable and cannot replace the `SimdPod` casts; `std::simd` is
  unstable. On stable, a kernel of exav's own on ARM64 and wasm32 needs one
  `unsafe` call per entry point when its loads go through two 64-bit lanes;
  x86-64 adds the run-time detection site. Then a top-level `simd` feature in
  exav (off by default) that turns on the SIMD paths of the dependencies that
  have one, each a `[[switch]]` of the register, with the speed it brings
  measured by the stats script. In the viewer's wasm modules SIMD can be on
  whatever the native default: a fault in a module stays in its linear memory
  and its worker, and the frame and the sink checks bound what its output can
  do; wasm SIMD (`simd128`) is chosen at compile time, not detected at run
  time, and a module built with it does not load in Safari before 16.4, the
  viewer's minimum since its PDF module uses it. The WASI build of exav-core is a
  scanner: its verdicts are what a fault would change, so it follows the
  native default.
  The research, done on 21 December on ARM64 (x86-64 not measured), as the
  time with SIMD over the time without, kernel by kernel:
  - the gains: zune-jpeg's NEON 0.57 to 0.77 (same bytes on the images
    tried), memchr and simdutf8 (on today) 0.35 and 0.24, moxcms 0.36 to
    0.52 (not on the scan path), zenjxl lossy 0.47, vello_cpu 0.75 natively
    and 0.26 in wasm with `simd128`; none for hayro-jpeg2000's `simd`
    natively, and 13 percent slower in wasm without `simd128`; base64's
    `simd-unsafe` 0.44, but exav's four callers use the general engine, so
    the feature alone changes nothing; zlib-rs 0.31 to 0.67 of miniz_oxide,
    of which its SIMD is 2 to 8 points;
  - the ways: fearless_simd, wide, `std::simd` and safe intrinsics are within
    5 percent of raw intrinsics on byte and f32 kernels; `wide` expands to
    about 4,900 `unsafe` tokens, and `multiversion` and `archmage` put a few
    into the calling module even under `forbid(unsafe_code)`, which neither
    the lint nor the script sees; `pulp` has no byte operations;
  - fearless_simd as the first audited crate: 34 of its 99 tokens covered by
    a check (types, `cfg`, compile-time assertions, Miri over upstream's
    tests: 0 undefined behaviour), 14 x86 feature-list sites with none (8 of
    them a script could compare), 51 `SimdPod` impls for standard and
    `core::arch` types covered only indirectly.
  Decided on 21 December: the `simd` feature, off by default, turns on
  zune-jpeg's SIMD only (`x86` and `neon`), and only once the image-hash parity
  tests pass with it on ARM64 and on x86-64 and its sites are audited. Since
  then zune-jpeg 0.5 is a copy in exav-unpack without its SIMD code, so the
  feature can only turn on that of 0.4.21, the decoder of JPEG in TIFF; for the
  other JPEGs the code would have to be brought into the copy, with its
  `unsafe`. What stays open is in the 0.0.5 decisions: the viewer's `simd128`
  build, the register entry, where the x86-64 figures come from.
- **A safe inflater (0.0.5, an experiment decided on 21 December)**:
  `fdeflate` and `zune-inflate` have no `unsafe` and inflated at 0.54 to 0.70
  of miniz_oxide's time on ARM64 (whole buffers); zlib-rs is 0.31 to 0.67 with
  432 tokens and is not taken. Check raw deflate, streaming in bounded steps,
  damaged input reported as such and the bounds exav puts on output, then a
  stats run on ZIP and OOXML. It replaces miniz_oxide only where it holds on
  all four, and a crate is added only if one goes.
- **Anneal, proofs of Rust code in Lean 4 (0.0.5, research)**:
  https://github.com/google/anneal (Google; BSD-2-Clause, Apache-2.0 or MIT;
  alpha by its own README, prereleases only, `cargo-anneal` 0.2.0-alpha.19 of
  16 December 2026) checks that Rust code has no undefined behaviour and meets
  contracts written in Lean 4 (`cargo anneal verify`, with a receipt). Tried
  on 21 December on copies of `Budget` and of the CFB offset arithmetic: its
  toolchain is for x86-64 Linux with glibc only (840 MiB download, 3.7 GiB
  unpacked) and reads one crate with no dependency; its automatic proof covers
  the absence of undefined behaviour in scalar functions without calls, not
  division (`ratio_guard`), `checked_*`, slice ranges or closures, so the real
  `Budget` and CFB `window` are refused; any contract (never overflows, never
  skips the charge) is a hand-written Lean proof, 40 to 190 lines per line of
  Rust in its own examples. It reaches neither the `unsafe` of exav's own
  code (libc calls, `fork`, signals, shared memory) nor `core::arch`,
  `transmute` or the SIMD sites of the item above. It waits for a
  release; Kani was tried meanwhile (the 0.0.5 decisions below).
- **Decided on 21 December for 0.0.5, what no other item says yet**:
  - chrono is in the `exav-unpack` command only. To look at again: its
    maintainer is winding it down (RUSTSEC-2026-0543, informational), and it
    brings iana-time-zone. A listing could do without it: a DOS time (ZIP,
    LHA, ARJ) has no zone and is printed as it is written, with nothing after
    it, and only a Unix time would change, from local time to UTC with a `Z`.
    What needs the machine's time zone is extraction: the date given to a
    file from a DOS time is read in local time, as unzip does, and the
    standard library has no way to know the zone. The choices are chrono, a
    reader of `TZ` and the zone file, another crate, or dates read as UTC.
  - mail-parser stays at 0.11.9, which has no `unsafe`. The 1.0 line is a
    rewrite for speed: 108 `unsafe` tokens in its SIMD scanners and UTF-8
    module, `simdutf8` and `encodify` as new dependencies, Rust 1.98. 1.0.5
    has the same as 1.0.6 but for the limits on header fields.
  - The `[[audited]]` class of the register, zune-jpeg first, Miri at each
    version; the four switches exav already makes are recorded now.
  - Kani tried on `Budget` and the offset formulas (no bug found), and the
    proofs removed: without a CI job nothing compiled them. Try again once
    Kani compiles `HashMap::new` (model-checking/kani#5101), so that `Budget`,
    the part worth proving, can be. Its proofs also need a stub with `unsafe`,
    which exav-unpack forbids outside `cfg(kani)`.
  - The bytecode guide uses the programs of the official database only.
- **Decided on 22 December for 0.0.5**:
  - `--partial-as ok` keeps deciding the exit code of a run that
    `--max-scan-secs` cuts short. Its documentation says that it is for
    clients that cannot take `PARTIAL`, and not recommended otherwise.
  - The README's promise on files not fully read stays as it is: a file that
    breaks it is a bug.
  - `@exav/fonts-cjk`, to do: `fonts.json` could say which
    characters each file has. A Japanese font whose text has a character only
    the Chinese file holds would then find it, and the file of common
    characters would not be fetched for a rare one.
  - Form values of a PDF are shown and not editable.
- **Decided on 23 December for 0.0.5**:
  - A camera in the `--view` of `exav-render` comes with models.
  - A PDF in the viewer: the author's wish against copying or printing is
    ignored.
- **Decided on 24 December for 0.0.5**:
  - The work on the speed of exav's PDF engine goes on, against pdf.js, in every
    area and on more files.
  - Not done: BetterOffice; a 0.0.4 patch for JPEG 2000 memory (it goes out with
    0.0.5). Later: more DICOM compressions, and DICOM overlays.
- **Decided on 28 December for 0.0.6**:
  - **The daemon joins split archives**: given one part, it looks for the others
    beside it, as the command does. Only names made from the part it was given, in
    the same folder, regular files that its own user may read, no link followed out
    of the folder, and under the limits of the scan.
  - **The updater checks what it installs**: the checksum of a downloaded database
    before it replaces the old one, and a warning when its version is lower.
  - **Full SVG support**: one SVG reader for everything, giving a `draw::Scene`
    that our rasterizer draws. Today only the viewer shows an SVG file, through
    the browser, and the Office engine reads only the SVG that it writes itself.
    - Text with our fonts, gradients, patterns, clips, masks, filters, `use` and
      symbols, CSS, embedded pictures, and `.svgz`. No script, no animation,
      nothing fetched.
    - Used by `exav-render`, the thumbnails, `--qr`, the pictures of Office files
      and of other documents, and the viewer if it equals the browser.
    - The size of the XML, the expansion of `use` and the filters count against
      the limits; what is left out is said. Fuzzed, and compared with browsers
      and with resvg's test files.
    - Writing SVG (`-o page.svg`, see "SVG, later" above) is the other half.
    - To choose first: usvg, resvg or a reader of our own.
- **What a graceful stop does not do yet**: on Windows a stop ends the daemon at
  once, and on macOS a new connection waits in the queue until the daemon has
  ended, where Linux refuses it.
- **Decided on 28 December**: the photos of a PDF made for newsprint keep the
  colours that the file describes, with no black point compensation.
- **Decided on 28 December for 0.0.5**:
  - **Thumbnails from the daemon**: an option of `EXINSTREAM` (such as
    `EXINSTREAM THUMBNAIL=256`) that adds a small PNG to the JSON answer. It is
    drawn once the verdict is known, from the file already received, and never
    for an infected one. A drawing that fails or runs out of time changes nothing
    in the verdict: the answer says that there is no thumbnail, and why. A build
    feature, and a flag of the daemon, off by default; its time, memory and size
    are settings. Not for ICAP, whose answer has no place for a second file.
    One worker scans, hands over the verdict, then draws from the same bytes: a
    crash while drawing costs the picture only. The worker is stopped when the
    drawing's time is up or the client leaves, and a daemon without a worker
    pool offers no picture. A file that is `PARTIAL` or that
    one of exav's passwords opens is drawn too. Fonts are built in, and a folder
    can add to them. `exav-render` draws with the same code.
    The size is one number or a box (`320x180`): the picture keeps its
    proportions and fits inside, with no cropping and no bars.
    A second command (such as `EXTHUMBNAIL 256`) draws without scanning: its
    answer has no `status`, so it cannot be read as a clean verdict. Over HTTP
    the same is `POST /api/v1.0/thumbnail`, whose answer is the PNG itself, or a code
    and a reason when there is none.
    First PDF, DWG, DXF, images and camera RAW; then Word, Excel and PowerPoint,
    and DOC, XLS, PPT, RTF and OpenDocument through their converters.
- **Also decided on 28 December for 0.0.5**:
  - `--qr` reads the codes in the pages, sheets and slides of Office files, drawn
    by the same engine as in the viewer.
  - More pages on the site, later: Nextcloud, S3, a nightly scan in Kubernetes,
    a list of programs known to work.
- **An HTTP address that scans the file it is sent: decided on 28 December for
  0.0.5.** `POST /api/v1.0/scan`, the connection open until the answer, no queue,
  no scan of an address given by the client. 200 is clean, 406 infected, 422
  partial, 500 an error; a client that asks for signs of life gets 202 at once
  and reads the verdict in the body. No password, any web page may call it, no
  `clamav-rest` path: a token and that path can come when someone asks. Later,
  for several instances that talk
  to each other: jobs asked for by id and results by hash; their paths are kept
  free.
- **The HTTP API of [file-scanner](https://github.com/suitenumerique/file-scanner)
  (after 0.0.5)**, so that exav can take its place. exav's paths have its
  `/api/v1.0/` prefix since 1 January; its client is django-lasuite. Off unless
  the keys of callers are configured. Its other paths answer `501` in 0.0.5
  (`Route::Planned`). To add:
  - `POST /api/v1.0/scan-async`: `url`, `filename`, `webhook_url`, `metadata`
    and `encryption` in JSON, answered `202` with `job_id` and `status`
    `pending`. The queue is in memory: a caller sends a lost job again.
  - Callers' requests signed with Ed25519 (JWT bound to the method, the target
    and the body), with the key settings of file-scanner.
  - The result posted to `webhook_url`, signed and tried again, and the public
    key at `/.well-known/jwks.json`.
  - Files encrypted by the caller (`aes-256-gcm-chunked-v1`), decrypted before
    the scan.
  - The hosts a file may be fetched from and a result posted to, as a list;
    private addresses refused unless listed.
  - In the answer of `/scan`, beside the members it has: `malware` (`true`,
    `false`, or `null` when not known), `scanners`, `error_kind`, `error` and
    `api_version`. The `categories` and `scanners` parameters, `400` today.
  - `/api/v2.0/`, whose `verdicts` has a word for a file not fully examined.
  - Two differences to settle: file-scanner answers `200` whatever the verdict
    and `503` when no engine ran, where exav has `406`, `422` and `500`; and in
    a posted result `status` is that of the job (`done`, `error`), not the
    verdict.
  - Last, as no client uses it: `GET /jobs/{job_id}`.
- **Word, Excel and PowerPoint drawn natively: decided on 28 December for 0.0.5.**
  A render-only copy of BetterOffice (Rust, Apache-2.0) in the tree, all three
  formats. The outside crates it calls are replaced by modules with the same
  functions over what exav already has (`yrs` by a plain document in memory), so
  that upstream's code stays close to unchanged and later versions can be merged.
  No C, no `unsafe` of ours, as few new crates as possible. The viewer moves to
  it in the same release, and the JavaScript Office library leaves with all the
  code that serves it: one engine, no switch.
- **Proposed on 1 January, not decided, no release chosen**:
  - Names that read the same in every command: one way to say "fetches over HTTP"
    and another for "serves HTTP"; the same password options in `exav`,
    `exav-grep`, `exav-qr`, `exav-unpack` and `exav-render`; `-` for standard
    input in `exav-grep` and `exav-qr`; library fields named after their flags.
  - A list of malicious links, as a signature file: every link exav finds in what
    it opens (mails, documents, files in archives, QR codes) is looked up in it,
    and a listed one is a detection. An entry is a host, with its subdomains, or
    a full URL, which never stands for its whole host. List and links are brought
    to one standard form first. To write: a finder of all the links of an object
    (the text readers keep only some today), the standard form, the reader of the
    file, a list of exceptions. No lookup over the network, no scores, no new
    crate. To settle: the file format, and whether spam domains belong in it.
  - An access key in the path of a `--sig-sources` URL is written to disk, as the
    name of a folder (`sig_dest` in `exav-update`). Name the folder without it,
    and keep finding what was fetched under the old name.
- **Decided on 1 January for 0.0.6**:
  - Public lists of malicious files and links, as signatures: try, then document,
    what loads today without new code. MalwareBazaar's hashes (turned into
    `.hsb`), URLhaus's `.ndb` file through `--sig-sources`, YARA rules. To check
    first: a URL with capital letters, and one URL in a mail, a DOCX, a PDF, a
    ZIP and a QR code, against one signature. Each list has its own terms of use:
    exav ships none.
  - The same guide for exav behind rspamd: by default rspamd delivers a mail
    whose scan answers `ERROR`, and it does not know `PARTIAL` (`--partial-as`
    turns it into a status it knows). Its `patterns` setting gives a detection a
    symbol and a score of its own.
- **Decided on 25 December for 0.0.6**: readers for PyInstaller and single-file
  .NET programs, PST, LVM, XFS and btrfs. A mail viewer (`.eml`, `.msg`, `.mbox`)
  after 0.0.5, and EPUB later.
- **Decided on 24 December for 0.0.6**:
  - A suspicion has no verdict of its own: it is FOUND under a `Heuristics.` name,
    when asked for, and the JSON output says that it is one and how sure it is.
  - A trial, outside exav, of small local models on macros, scripts and mails, and
    of a classifier on Windows programs: what they find that the signatures miss,
    how many clean files they accuse, the time.
- **Hashes and ciphers stay on the RustCrypto crates** (decided and done on 21
  December): the hayro copy's own code of the same algorithms is gone. In-tree
  Rust measured on ARM64 is 2.1 times slower for MD5, 12 for SHA-256 and 12 to
  19 for AES (the crates use the CPU's instructions, whose intrinsics need
  `unsafe`), and every file is hashed with MD5 and SHA-256 under the official
  databases: a scan of executables would take about 24 percent longer, by an
  estimate from the hashes' share of the CPU time.
- **Zero `unsafe` in exav-core's shipped tree.** Counted on 2026-11-19 in the
  expanded source of what each target compiles, default features: 3,626
  keywords in 49 crates on x86-64 Linux (3,160 on ARM64 Linux, 3,222 and 3,834
  on macOS ARM64 and x86-64, 3,628 on Windows). Zero holds for exav-core as a
  library: `[patch]` and build flags reach exav's own binaries only, not
  exav-core taken from crates.io, so they may make the binaries faster but do
  not count. A crate that only declares C functions (plain `extern` blocks) is
  accepted, since a call to one needs `unsafe` and no other crate has any; the
  count then also takes what the compiler's `unsafe_code` lint flags without
  the keyword in edition 2021 code (`#[no_mangle]`, `#[export_name]`,
  `#[link_section]`, `global_asm!`). Done since: base64 without
  `simd-unsafe` (8 keywords fewer), LHA on exav's own reader (delharc, chrono
  and iana-time-zone gone from the library). regex-automata is asked for
  without `dfa`, and nothing turns `dfa-search` on since the YARA parser is
  vendored without rowan, indexmap and bstr. HMAC and PBKDF2 are exav's own (`hmac`, `pbkdf2`, `cmov` and
  `ctutils` gone: 122 keywords). ELF is read through the `elf` crate (none in
  `elf`). The `zip` crate dropped (every ZIP reading and writing is exav's own:
  2 crates and 57 keywords fewer in the scanner's default tree, 5 and 523 in
  the browser builds). PE on exav's own reader (goblin, scroll and plain
  gone). Later, by keywords removed per line written: the hashes and AES
  in-tree (plain Rust is slower where the CPU has SHA or AES instructions:
  measure on x86-64 first); the image decoders vendored; the encodings
  in-tree; ruzstd vendored with a safe window; flate2 to miniz_oxide, crc32fast, num-traits.
  The regexp prefilters (memchr, aho-corasick) are the hard core and need a
  safe prefilter first: a safe byte search in fearless_simd, wide or
  `std::simd` matched memchr's NEON on an absent byte (0.28 to 0.33 ms per
  16 MiB against 0.30, 21 December); short haystacks and dense matches are
  not measured yet. A feature reachable only through another crate's
  manifest (simd-adler32 through flate2 and png, moxcms through `image`) is a
  vendoring decision, not a switch.
- **The HTTP and TLS stack, compared (0.0.5)**: ureq, rustls and `ring` are
  the only C and assembly in the tree (the `http` features, exav-update, the
  Docker image), and ureq 3.6 moved its default provider to aws-lc-rs (kept on
  `ring` in code since 0.0.4, though rustls 0.23.48, which ureq 3.6 needs,
  deprecates that provider: it has no post-quantum key exchange, and puts
  secp384r1 before x25519). Compared on 21 December:
  - HTTP clients: ureq is the only one with a resolver hook (the address
    guard of `source.rs` is applied where each connection is made), per-hop
    redirect control, gzip, the proxies of the environment and a connection
    pool, with no thread but its resolver's. minreq and attohttpc have no
    resolver hook (minreq also runs each request on a thread it leaves behind
    at a timeout); reqwest's blocking client and hyper's bring a tokio runtime
    and its threads. exav uses three of ureq's `unversioned` APIs (the
    resolver, the connector, the provider), outside its semver promise.
  - TLS, stripped size over ureq with no TLS: `ring` +1154 kB (210 `unsafe`
    tokens, 5.9 MiB of C and assembly source); aws-lc-rs +2440 kB (11,711
    tokens, 50 MiB of C, post-quantum, FIPS builds); Graviola 0.4 +2350 kB (no
    C, 152 inline `asm!` blocks, post-quantum, by a rustls maintainer, 0.x and
    unaudited, x86-64 and ARM64 CPUs with given features only, a panic
    elsewhere). No pure-Rust provider is usable for a client of arbitrary
    servers: rustls-pure verifies no RSA signature, the libcrux provider no
    P-384 or RSA PKCS#1 v1.5 (both failed real hosts here), rustls-rustcrypto
    is a pre-release that says not to use it in production. native-tls cannot
    serve the static musl binaries or the `scratch` image.
  - The `ring` provider's deprecation is a warning: rustls 0.24 keeps
    `rustls-ring` as a first-party provider. What `ring` lacks is the
    post-quantum key exchange, which protects recorded traffic; the database
    is public and its integrity rests on the certificate check, which no
    candidate makes post-quantum.
  Decided on 21 December: `ring` stays. To look at again when ureq moves to
  rustls 0.24, when Graviola reaches 1.0 or an audit, or when a pure-Rust
  provider verifies RSA and P-384 with an audit.
- **fancy-regex back to a dependency**: what keeps the copy (0.22.0) is the
  saturating size analysis, the optimizer guard for `(?:a+b?a*)+`, the repeat
  fix for an atom of variable size, and the work accounting of
  `--max-regex-steps`, which would have to live outside the engine. exav's
  own fixes are not reported upstream. Then follow the README's steps back; that
  also drops `matches`, `quickcheck` and the direct `bit-set`.
- **`image` brings `moxcms` and `pxfm`** (about 570 `unsafe` keywords in the
  default tree) for ICC transforms exav never calls; no feature turns them off
  and the pin is ClamAV's version. Options: vendor the containers and codecs
  `exav-render` uses from `image` as was done for JPEG and TIFF, or ask
  upstream for a feature. 0.25.10 still requires moxcms 0.8 with its default
  (SIMD) features. Others asked already (image issues 2617 and 2626, open); a
  maintainer answered that colour management cannot be made optional.
- **`quick-error` and `bitstream-io` stay**: `image-webp` brings the first
  and the ARJ reader uses the second.
- **`encoding_rs` stays at 0.8.40 or later, with `simdutf8`** (135 `unsafe`
  keywords): 0.8.40 to 0.8.44 fix decoder buffer boundaries and a size
  computation panic on 32-bit targets, which a pin back to 0.8.35 would lose.
- **`ppmd8` back to `ppmd-rust`, once it allocates its model zeroed**:
  1.5.2 writes the whole model when it makes it (`resize`), 38 ms for a
  member that declares 256 MiB, so a ZIP of 2,000 tiny members that each
  declare it would take about 76 s, where the copy takes 0.13 s
  (`vec![0; n]`).
  To be asked upstream. The swap was made and compared, then undone: on the
  repository's method-98 members, the cut-off fixtures and 180 encoded
  streams, cut at many points (5,533 runs), both readers agree; on 16,000
  mutated streams no side panics and the bytes delivered are the same. The
  one difference: the crate reports an end marker that leaves the range
  coder's code nonzero as damage, as 7-Zip does, where the copy ended there.
  What the swap must keep: `Ppmd8Decoder` reads the end of its input as the
  end of the data, where the copy reports a stream cut short, so a member of
  unknown size cut short would read as complete; it refuses a stream of
  fewer than 4 bytes at its start; and a `read` that fails drops the bytes it
  decoded, so the wrapper reads it a byte at a time. 1.5.0 also added
  `Ppmd7aDecoder`,
  with the carry-less range coder RAR 3 and 4 use: with RAR's escape codes on
  top it decodes 1,967 PPMd members of 55 real RAR 4 archives to their CRC. It
  cannot start its range decoder again on new input with the model kept,
  which a PPMd block without the reset flag needs (a solid member, PPMd after
  LZ). To be asked upstream; with it the `ppmd7` copy can go.
- **`html5gum` 0.9.2**: it reads `<?` as a processing instruction (a new
  `Token::ProcessingInstruction`, so `html.rs` needs an arm), where 0.9.0 and
  the HTML standard give a comment: the comment's text, and an unterminated
  one at the end of the input, differ. Text, links and truncation are the same
  over the text suites' pages, crafted tokenizer cases and every character
  reference. Check what clamscan's normalised page keeps of `<?` (black box)
  before following the pin.
- **`logos` generates the lexer of the YARA parser** (`src/yara/parser/`). Its
  `forbid_unsafe` feature is off: time a load of a large rule file with it.
  Dropping the crate means a lexer written by hand for its three modes, which
  then no longer merges from yara-x.
- **`chrono` is unmaintained (RUSTSEC-2026-0543, ignored in `deny.toml`).**
  exav-unpack's CLI uses it for local times, and the tests reach it through
  `delharc`, the LHA reader's oracle. Its maintainer points to `jiff`. The
  choices for the CLI are in the 21 December decisions above.
- **`paste` is a `deny.toml` ignore**: it is unmaintained, build-time
  only, and comes from `zenjxl-decoder-simd`'s `simd_function!`, which expands
  to `paste::paste!` in the decoder. Dropping it means copying that 9,000-line
  crate (and rewriting the macro) for no change in the module; not worth it
  until the macro changes upstream. It has: zenjxl-decoder 0.4.0 uses `pastey`
  instead, so the ignore goes with the move to it.
- **`mail-parser` stays on 0.11.** 1.0 is a rewrite that needs Rust 1.98 and
  adds SIMD `unsafe`, `encodify` and a hard `simdutf8` dependency.
