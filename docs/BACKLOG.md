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
  file after the first. Not reached, and not said: the cover pictures of MP3,
  FLAC and MP4; PSD, ICNS, HEIF and AVIF; EMF and WMF; a PE file's icons; a
  font's PNG strikes; `data:` pictures of SVG (those of HTML are read); RTF
  `\pict`. To do: a reader for each of those in exav-unpack whose members are
  the pictures (the covers and the PSD thumbnail first); a JPEG that is also
  another archive is typed as that archive and its pictures not listed (the
  second reading `also_reads_as` does not know the pictures yet). HEIF and AVIF
  need AV1 and HEVC decoders.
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
  not a member, so not read). Not said: a CCITT or JBIG2 stream the decoder reads leniently
  (garbage or a missing page information is a white image, a truncated stream
  is the part drawn). The reader (exav-qr)
  checks the deadline, a memory budget and the caps on finder patterns and
  candidate grids in its own loops, so the `qr` feature builds with
  `panic = "abort"` too. There a panic on a crafted image is not contained
  (`catch_unwind` needs unwinding): the panic sites of exav-qr and of
  exav-render's `qr.rs` that image content reaches are removed, but the
  decoders under them (`image`, `png`, `gif`, `bcdec_rs`, hayro's JPEG 2000,
  JBIG2 and CCITT decoders, `zenjxl-decoder`, exav-unpack's RAW and TIFF
  readers, hayro behind `text-pdf`) are not audited for panics.
- **QR codes: more PDF color spaces**: read Lab, Separation and DeviceN (their
  tint transform needs PDF functions, types 0, 2, 3 and 4), and the TIFF
  predictor 2, in `exav_render::image::from_raster`; today these images are
  said and not read.
- **QR codes in what a file draws**: the pages of a PDF are read (shapes,
  strokes, glyphs, Type 3 fonts, patterns, inline pictures) in a build with
  the PDF text reader. Not yet, for 0.0.5: SVG; HTML tables and grids; block
  characters in text, Markdown, HTML and mail; cells of spreadsheets and
  tables of documents; shapes of presentations; DXF and DWG fills; EMF and
  WMF. The direction is the PDF one: exav-unpack describes what a file draws
  (filled shapes, or a grid of cells, which `--max-qr-grid-cells` is ready to
  bound), exav-render draws the shapes in grey, exav-qr reads them; a drawing
  not examined makes the scan `PARTIAL`. Three choices to make when 0.0.5
  starts:
  - SVG: usvg (the tree only, 11 crates, 17 `unsafe`) feeding our rasterizer,
    with our own XML parse first (no DTD, a node limit) and a fuzz target for
    `use`; or resvg (its own rasterizer, 15 crates); or a reader of our own.
    The pick so far: usvg.
  - Codes made of text in HTML mail (block characters, table cells): grids
    from the characters and cell attributes only, or with a CSS colour pass
    (inline styles, `<style>` classes, `bgcolor`; simplecss) so each cell has
    the colour a mail client shows. The pick so far: the colour pass.
  - Office, CAD and EMF: the models exav-render has first (XLS, ODS,
    SpreadsheetML, Numbers, DOC, ODT, RTF, PPT, ODP, Keynote, DXF, DWG), then
    readers for OOXML, EMF and WMF; or OOXML first. The pick so far: the
    existing models first.
- **One drawing path, native and on the web (0.0.5, to reflect on)**: today a
  PDF page is drawn natively only for the QR search (exav-unpack's `Scene`
  from hayro's device, then exav-render's `scene.rs` in grey, no
  antialiasing); DWG and DXF are drawn only in the viewer (WebGL,
  `ts/cad/renderer`), 3D models too, and PDF there by pdf.js. The direction:
  each format that draws describes it once, in Rust, as a `Scene` (paths,
  fills, strokes, clips, glyph outlines, pictures, transforms), and backends
  take it: pixels natively (the QR search for every such format, a command
  line render, thumbnails), SVG, and the viewer (its WebGL renderer fed the
  same `Scene`, or the native rasterizer built to wasm). It is the path of the
  item above, for every format.
  - **The formats**: PDF (done), DWG and DXF from exav-render's drawing model,
    the shapes of presentations, SVG, EMF and WMF, spreadsheet cells, the
    grids of block characters in text and mail. A document whose text flows
    into pages (DOC, DOCX, ODT) needs a page layout engine first; its QR codes
    are pictures, read already.
  - **3D**: the viewer keeps WebGL for turning a model. Natively a model is
    drawn in a few fixed views (along each axis, and facing its largest flat
    faces) with a depth buffer, as polygons into the same `Scene`, so that a
    code modelled as raised modules (a printed tag) is read in the view that
    faces it. A code in a texture is a picture.
  - **The rasterizer**: Skia itself is C++ (rust-skia's bindings, CanvasKit
    in the browser), against pure Rust and no `unsafe`. In Rust: vello_cpu
    (in the tree already, under hayro-interpret; its SIMD crate
    fearless_simd holds `unsafe`), tiny-skia (a subset of Skia; its `unsafe`
    to count), or `scene.rs` grown with colour and antialiasing. To measure:
    quality against the viewer's drawing, speed natively and in wasm,
    `unsafe`, wasm size.
  - **A command line**: `exav-render`, the crate's name, as for the other
    tools: `exav-render FILE -o page.png` (or `.svg`), the page or a
    drawing's paper layout to draw, a scale or a size, and the scanner's
    limits, since it reads untrusted files.
  - **First step**: one design run: the `Scene` each format needs (what
    exav-unpack's has and lacks), the rasterizer measured, and DWG drawn from
    the command line against the viewer's drawing of the same file.
- **One PDF parser: hayro-syntax, vendored and patched (0.0.5)**: exav reads
  PDF with two parsers today, against the rule of one reader per format:
  exav-unpack's own (`formats/pdf.rs` and `formats/pdf_parse/`: the members
  the scanner reads, the encryption, the image screen) and hayro-syntax, under
  hayro-interpret and hayro-font (`text/pdf.rs` and `text/pdf_draw.rs`: the
  text and the drawn pages, behind `text-pdf`), the two mixed in that path.
  The direction: one parser, a copy of hayro-syntax vendored in exav-unpack,
  which `[patch.crates-io]` hands to hayro-interpret and hayro-font unchanged
  (as the viewer does for `zenjxl-decoder`), and exav-unpack's own parser
  deleted. hayro-syntax already reads each object at its cross-reference
  offset, with a repair when that fails, and reads the page tree, content
  streams, encryption and filters.
  - **The copy**: `forbid(unsafe_code)`, a README of every difference, and
    the merge of each hayro-syntax release. Its `unsafe` feature off (no
    zlib-rs, no SIMD in its image decoders), its `transmute` in `page.rs`
    replaced; moxcms, under hayro-interpret, without its default SIMD.
  - **Its patches**, from what exav-unpack's parser does today (its tests,
    the golden set and the fuzz findings are the list):
    - every `N G obj` header of the file walked for the members, so that an
      object the newest cross-reference data does not reach (a revision it
      replaced, an object no section lists) is still scanned, but not inside
      a stream whose `/Length` and `endstream` agree: today's walk resumes
      after the first `endobj` it finds in an object, so a plain PDF holding
      an uncompressed PDF in a stream has the inner file's objects read as
      its own, and an encrypted one among them is `UNSCANNABLE`;
    - the encryption: a dictionary that only that walk finds is read both
      ways, plain and decrypted (0.0.4); when no password opens the one it
      finds, the file is read plain only, with nothing said: try each
      dictionary and `/ID` the walk finds (a cross-reference section with no
      `/ID` takes the file's first, which may be another document's), and
      when none opens, scan the plain reading and say the file was not
      opened (`PASSWORD-PROTECTED`); when the user and the owner entries
      give two keys (one of them damaged), what each key decrypts is read,
      where pdf.js takes the user's and hayro the owner's; a dictionary it
      cannot read refused, not taken for none; strings decrypted where hayro
      left cipher text (an input of the 20 December campaign);
    - exav's limits: their reasons, the bytes parsed again charged, a bound
      on what its decoders expand to from `--max-object-bytes`, a nesting
      bound for Type 3 glyphs and tiling patterns;
    - a setting that interprets the layers hidden by default and tells the
      device which shapes they hold, so that their codes are read and
      nothing is said of them;
    - what exav-unpack or pdf.js reads that hayro does not. The `pdf_readers`
      comparison has only looked for what hayro reads and exav-unpack does
      not, so it runs once the other way before the old parser goes.
  - **On top**: the members (scripts, URIs, launch actions, embedded files,
    XFA, the image screen, the member names the other crates use) rewritten
    on the copy's objects; the golden set says what changes.
  - **Fuzzing**: `pdf_readers` compares the copy with upstream hayro-syntax,
    so that only the patches show.
  - **What it closes**: the reading differences that `pdf_readers` found in
    the 0.0.4 round, where hayro reads the object exav-unpack misses: an
    object whose `endobj` is damaged, or that leaves a string or a dictionary
    open, takes the header of the next one; what is not a name where a key
    goes is skipped as one token, where hayro skips the whole value; a header
    inside a dictionary ends it; the encryption dictionary is found by
    walking the objects, the last of that number with its keys winning, not
    at its offset; a comment between the number and the generation of a
    header; a header number glued to the text before it (`endobj419 0 obj`).
    And an end of line in a literal string becomes one LF, as the
    specification says and hayro does (exav-unpack and pdf.js keep the
    bytes).
  - **Then**: the drawn reading of PDF pages comes with `qr` alone (one line
    in the `qr` feature of exav-render, exav-core and exav-grep) and the PDF
    text reader can be a default; an issue to hayro asks for the switches, so
    that the copy shrinks. The base of the viewer's own PDF engine below.
  - **First step**: one design run: what exav-unpack's parser does that
    hayro-syntax does not, a prototype of the copy behind
    `[patch.crates-io]`, and its golden differences, the inputs `pdf_readers`
    found in the 0.0.4 round, time and memory on large PDFs.
- **QR codes drawn in PDF pages, what is left**: hayro leaves out the content
  of a layer hidden by default and does not tell its device, so a page that
  uses one (in marked content, or a form or picture its resources name with a
  hidden `/OC`) is `PARTIAL` as a whole. A shading is not drawn, so a code made by a
  sampled function (a type 1 shading whose function holds the modules as
  samples, a picture in all but name) is not read. An inline picture whose
  colour space is an `Indexed` one with its lookup in a stream is said, not
  read.
- **QR codes: module size**: exav-qr reads a code at 3 to 4 pixels per module
  and misses many at 1.5 to 2.7; anything that draws a page for it chooses
  its scale from the drawing.
- **QR codes: what is left of the gate**: a page too long to hold (past
  `--max-object-bytes`) says nothing of the pictures in its text, where an
  image too long to hold is said. A Targa file has no signature, so an object
  whose first 18 bytes read as a Targa header is held whole before the decoder
  refuses it (none of 113,847 system files did).
- **Visible-text layer for the scanner**: let signatures match a document's
  extracted text (the `--text` extractors), not only its bytes. Done for
  Markdown, HTML, the XML parts of Office and OpenDocument files, drawings,
  (opt-in) PDF and (opt-in, `visible-text-office`) the legacy and flat office
  formats: `visible-text` in exav-core, `exav-grep --text`, through
  `exav_render::text::visible_text`, matched as a text view; a link's label and
  target are in that text, and `--detect phishing` judges them. An office
  document whose text cannot be taken out (encrypted, past a limit, damaged)
  marks the scan incomplete. To do: the text of animations (the converters
  leave it out); PDF text
  without hayro's `unsafe` (0.0.5, below) so that it can be a default; making
  `visible-text-office` a default (the readers are the largest of the scan).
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

- **What bounded detection does not look at.** Detection reads the first
  4 MiB, the end, and the places a structure names: the 1 MiB after a PE's
  image or an ELF's last segment or section, the `SCRIPT` and `CABINET`
  resources, Inno Setup's loader table. Left: an archive more than 1 MiB
  after the image; the `SCRIPT` resource of an AutoIt version without the
  marker detection types it by; a self-extractor that keeps its archive in a
  resource of another name.
- **The formats page, what is left**: 34 formats have no file in the
  repository the detection test can run, so only their magic is checked
  (those not in its `FIXTURES` table); 29 have no specification link (no public document, or
  only their source); the links to the Library of Congress for DNG, TIFF and
  SWF, to libyal for GPT and to ECMA TR/112 for UDF stand in for the owners'
  documents, whose sites refused an automated check.
- **The registry's `magic` of video, audio and HEIF is read by nothing**: the
  viewer opens them by extension and type (`detect.at` says `name`), and its
  sniffer has none of those signatures, so its registry test skips them; the
  `sniffs` of audio (`application/ogg`) has no code either. Either the viewer
  types them by those bytes, or the entries drop them.
- **One reader per format, what is left**: the compound file, the encrypted
  workbook, RTF, BIFF, HTML, XML, OfficeArt, the PowerPoint records, the Word
  FIB, the code pages and the ZIP directory are read once for the scanner and
  the converters ([ARCHITECTURE.md](ARCHITECTURE.md)). Apart still: the XML
  of DMG's property list (`formats/udif.rs`) and of 3MF models
  (`exav-render`'s `threemf.rs`), which tokenize with quick-xml on their own
  configuration; the ZIP64 records, which `span.rs` (the join of a ZIP in
  parts) and `zip.rs` (`tail_end`) read beside `zip_dir`'s; and the JSON
  below.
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
- **DWG before R13** (AC1009 and older): reported as an unsupported version
  today; the ODA specification does not document these releases.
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
  with no literal prefix (a class or a wildcard first) is stepped byte by byte
  as the object is read (548 of the 2,552 of a real rule set, about 35 s of
  141 s on a 64 MiB file), and each pattern's prefilter searches each window
  on its own, where one multi-pattern search could serve them all; a regexp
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
- **A ZIP whose directory does not open, past the limit (0.0.5)**: its members
  are read from their local headers only when the archive is held whole, so
  past `--max-object-bytes` it is `LIMITS-EXCEEDED` with no member scanned (a
  cut download of a large ZIP, say). In 0.0.5 the local headers are read in
  one forward pass over the source, each member decoded as it is read, as the
  walk of a directory does; a member whose sizes follow its data needs its end
  searched for.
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
  takes the whole curve, counted.
- **CAB LZX and Quantum** lose the frame being decoded when a cut or damage
  stops it (at most 32 KiB of output). MSZIP and stored blocks keep the part
  of the block decoded before the stop. LZX is decoded by `lzxd`, whose window
  is private and which hands a frame over whole or not at all; the cheapest
  sound route is a vendored copy of it (MIT OR Apache-2.0, about 1,800 lines,
  as the CAB reader itself is) with a call that returns the decoded part of a
  frame. Quantum's decoder reads zeros past its input, so a part of a frame
  would need its own end-of-input check first.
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
- **JBIG2 symbol dictionaries** are bounded only by hayro-jbig2's own
  1,048,576-symbol limit (0.4.0): the symbol sizes sit inside the compressed
  data, so they cannot be counted against the memory budget before decoding,
  and the crate has no budget setting. Regions are counted (fuzz finding,
  docs/FUZZING.md), and so is the symbol count of a dictionary (at most eight
  symbols a byte: one with its count changed in two bytes took 100 s and 7 GB),
  but a dictionary within that count can still cost seconds. Needs a budget
  hook upstream or a pre-pass that bounds the dictionaries. hayro-jbig2 0.4.0
  has neither (its `DecodeSettings` has only `strict`): the 243-byte case
  alone grows to a 6 GiB cap in 40 s (118 s with 0.3.1), and exav's pre-pass
  ends it in 0.01 s. hayro's main branch has decoding stop on exhausted
  arithmetic data (PR 1372) and `DecodeSettings::memory_limit` (PR 1789).
  Recheck on its next release.
- **Image decode time**, measured on a build with optimisations: JBIG2
  regions decode at about 230 Mpx a second when the data is empty (a few times
  slower on real data), JPEG 2000 at about 50 Mpx a second, and the decode,
  grey conversion and Lanczos resize of a JPEG of 225 by 64,061 pixels (the
  shape of an 805-byte fuzz input) take 0.2 s. A decode is bounded by the
  memory budget (at most `DECODE_MAX`, 512 MiB, for a JBIG2 file's regions and
  for every image through `exav_render::image::decode`, and the same for the
  PDF decoders' regions), so a native decode is seconds; the decoders have no
  work budget of their own, which a JBIG2 symbol dictionary also escapes (see
  above). In the viewer the worker's 60 s timeout stops what is slower. The QR
  search holds a JBIG2 image's regions and page to `--max-qr-pixels` and its
  decoders to the buffer limit; a decode within those can still take about a
  second of a thread that the QR deadline cannot interrupt, and is checked when
  it ends.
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
  - JPEG upsampling, a quarter of the decode, does not vectorize in zune-jpeg
    built without its SIMD code (its only `unsafe`): a safe rewrite needs a
    vendored decoder. A JPEG with a restart marker on each row of blocks could
    also be decoded on several threads.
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
    delivery); propose a random-access archive source to @silurus/ooxml; Keynote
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
  January 2027), DNG's lens-shading opcodes, JPEG XL DNG (the `jxl` decoder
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
  polyface meshes and proxy shells. Pre-R13 DWG has no public specification.
- **PE emulator**: TELock (11 samples: its integrity check shows a message
  box and exits; needs a trace on real Windows, see the Windows VM item);
  Yoda's Protector (12: a loop that writes nothing new); MEW and RLPack (whole
  images, but the start of the program is not recognised); the start of
  WinUpack (2 of 12), Neolite and JDPack (1 each) is missed, and JDPack's
  image too; 3 WinUpack samples (Cacheset, Contig, DarkNamer) report a start
  at a second-stage stub address, so their member is not the program (the
  corpus test's code comparison shows it; WinUpack is not held to it); the
  corpus test measures one level, so a program packed twice counts as still
  packed there though a scan unpacks both layers; a UPX-packed self-extractor
  (an archive after the image) is read as the self-extractor by exav-unpack,
  so it lists no UPX layer, where the scanner unpacks the stub beside the
  archive (`scan_sfx_stub`; one walk wants the UPX reader to hand over the
  archive after the image, as the other packers' reader now does); ELF UPX
  files are typed without an image end to bound the search for an appended
  archive, as PE ones were; Eronana (a write fault at `0xfffffffc`: 6 whole images, no
  start); Amber runs its program from memory it allocated, so the image comes
  back as an allocation member and its start is not recognised; `wsprintfA`
  formats nothing; FSG is not named by the packer table on the corpus's
  samples (their members are `runtime-`). Order: MEW and RLPack's start, then
  Eronana, then samples of tElock, Obsidium, DxPack, PESpin and WWPack32 from
  a MalwareBazaar hash list labelled by Detect It Easy (files never committed).
- **A whole unpacked image the idle window calls unfinished**: an image is
  complete when the stub wrote every page of the sections it was filling, so
  one whose stub never writes some pages (uninitialised data, a relocation
  section it drops) reads unfinished: 21 of the 24 whole MEW and RLPack images
  of the packer corpus. None of them ends on the idle window today (they end
  on a read fault), so no verdict moves; a second signal that calls them whole
  without calling a stalled stub whole is to be found.
- **PE, from the research of November 2026**: loaders that write the program
  into a second process (a prototype routed by imports, behind a setting,
  measured on real samples before it is kept); 64-bit stubs (after measuring
  the share of 64-bit packed files: 57% of recent MalwareBazaar PE files, and
  UPX, the one packer that matters there, has a static reader); ClamAV's
  rebuilt file layout for ASPack, MEW, Upack and yC dumps (measured on 118
  such malware files: clamscan detects none by a hash over an unpacked
  image, so it is not planned); UPX code with its call filter and relocation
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
  - The daemon's 120 s per scan (`--max-scan-secs`) starts before the stream
    is read, so a slow upload counts against it. ClamAV's `MaxScanTime` does
    not count the upload. Start it once the stream is in, and let
    `request-secs` (600 s) bound the upload.
  - The Helm chart sets no memory limit, and each process's
    `--max-total-spill-bytes` is the whole spill volume, so several can
    overfill it. Wanted: a default memory limit, the volume shared among the
    processes, and a render check.
  - The updater honours no `Retry-After` and has no back-off: a check that a
    mirror refuses (`403`, `429`) waits one interval (2 hours) and the next
    tries every source again. Wanted: a typed error from exav-update and the
    wait it asks for kept by the poll loop.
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

- **A PDF engine of exav's own in the viewer (0.0.5)**: the reader in
  `ts/pdf` takes from pdf.js its document and pages (`getDocument`,
  `getPage`, `getViewport`), the drawing (`render`), the text layer
  (`TextLayer` over `getTextContent`), the links and the outline
  (`getAnnotations`, `getOutline`, `getDestination`). A wasm engine built on
  hayro over exav's one PDF parser (the vendored hayro-syntax above) would
  give the same data: each page's pixels, its
  text in the shape `TextLayer` takes, its links, the outline, destinations and
  page labels. pdf.js's DOM layers (`TextLayer`, the links) would be copied in
  under Apache-2.0 (licence, NOTICE, a note of the changes in each file), not
  its worker protocol or operator lists, which change between releases.
  pdf.js stays an engine the host can choose, as it chooses exav-render's
  converters or an external one for the office formats: an option of `pdf()`
  picks the engine, and `pdfjs-dist` stays an optional peer dependency (with
  the decoder fallbacks for it); a host that does not install it gets exav's
  engine and none of pdf.js's files. To settle first: which engine is the
  default, a measurement of the patched build with no
  `unsafe` and no SIMD on a sample of real documents (speed in the browser
  and natively, pages drawn blank, text layer quality), and a page drawn as
  pixels at each zoom against pdf.js's vectors. The rasterizer hayro draws
  with (vello_cpu, vello_common) has no `unsafe` of its own but is built on
  fearless_simd, whose public API is safe and whose source holds about 112
  `unsafe` tokens (1.3.0): 57 in `transmute.rs`, the casts and loads every
  level uses, the rest in the per-architecture levels and the runtime feature
  checks; a copy cut down to its plain-Rust level keeps the 57 unless they are
  rewritten.
- **A PDF with one very large picture ends the tab on iPad Safari (0.0.5)**:
  an A0 plan holding one 8,682 x 10,371 indexed picture (90 megapixels, Flate)
  and about 220,000 drawing operations. Measured in Playwright's WebKit at an
  iPad's viewport: the viewer peaks at 7.5 GB and holds 6.8 GB; pdf.js 6.4
  alone does the same (7.4 GB). The cause is pdf.js's worker when
  `OffscreenCanvas` exists: a picture over the largest canvas it finds (by
  creating ever larger canvases) is copied whole into a BMP, decoded again by
  `createImageBitmap`, then halved through further canvases, so the full image
  is held three or four times. With `isOffscreenCanvasSupported: false` the
  peak is 1.3 GB, but the page then draws the whole picture through one canvas
  of its size, past iOS's 16.7 M pixel cap. `maxImageSize` brings it to 0.8
  GB by leaving the picture out, which here is the page's table. hayro 0.10
  draws the page, picture included, in 0.26 s at 450 MB (native), with no
  canvas but the page's: the way out is the engine of the item above. hayro
  still decodes the picture whole (inflated, then expanded to RGB at full
  size; only JPEG 2000 is decoded at a lower resolution), so its copy should
  reduce while decoding: palette indices straight to the size drawn, rows
  inflated as they are reduced. The memory then follows the size drawn, not
  the picture's. A test with a generated repro, not this file: a PDF made in
  the test with one indexed Flate picture of some 9,000 x 10,000 pixels and a
  few hundred thousand path operations, drawn by the viewer in WebKit at an
  iPad's viewport with the web process held under a bound, and by the engine
  with its peak allocation held to a multiple of the pixels drawn.
- **PDF image decoders and pdf.js 6.5, what is left**: the frame is never
  built against 6.5, so its copy of the decoder fallbacks is tested only
  through a forced case (an esbuild alias in `scripts/build-frame.mjs` would
  build it once). The newest pdf.js the tests use (`pdfjs-dist-6.5`, an npm
  alias) is bumped by hand. JPEG 2000 against OpenJPEG: sYCC 4:2:0 with an odd
  image area offset gives the first row and column no chroma there and some
  here (RGBA only, 6.4 and 6.5 alike); a reduced decode of an image with an
  image area offset fails here (`Siz::reducible`); with `padComponents` false
  under 6.5 (pdf.js gives no options), two and five component images fail
  where 6.5's decoder gives their components.
- **One work budget for what a sandboxed frame sends (0.0.5)**: in place of
  the four options of `createSandboxedViewer` (`maxMessageBytes`,
  `maxMessageItems`, `maxMessagesPerSecond`, `maxItemsPerSecond`), one budget
  of work a second, where a message costs by its objects and its bytes, with
  `0` for off; a host has one number to set, and the refusal names it. To
  settle with it: the per-field caps (`MAX_ITEMS`, `MAX_TEXT`, `MAX_PATH`,
  `MAX_URL`, `MAX_HIGHLIGHTS`, the warnings) as options or not.
- **The host and its frame, from a review before 0.0.3**:
  - The frame's archive member list is not cut to `maxListItems` and
    `maxPathChars`: past them the host drops the whole message, where the
    archive could be shown partial. `maxHighlights` bounds the wire only: the
    frame's highlight engine keeps its own 1,000. The message weighing counts
    buffers, `BigInt` and `Blob` by their size; `ImageData`, `OffscreenCanvas`
    and objects of other prototypes are not refused, and on a refusal the
    closables in the part not walked are not closed.
  - A `controllers` message with one value the host refuses is dropped whole.
    The frame fits what it sends to the limits (`fitSnapshot`: names cut, an
    item with an id too long to name back left out); the archive members and
    the info counts are checked as they are.
  - A `replace` the frame never answers holds every later one: a frame that
    keeps to the protocol answers each, refused ones included.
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
- **hayro as the viewer's PDF rasterizer**: evaluated in
  `docs/PDF-RENDERER-EVALUATION.md` (1370 PDFs, harness in
  `scripts/pdf-compare/`). On par with pdf.js in wasm with SIMD and closer to
  poppler on shadings and fonts, but it opens no encrypted file, draws some
  pages blank and has outliers, and the text layer, links and outline would
  have to be built. The cheaper path is an optional engine with pdf.js kept for
  the interactive parts and as the fallback.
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
- **`mailto:` links in PDF files**: a Markdown `mailto:` link opens the mail
  program (through the host's question in the frame); a PDF's is not a link
  (`readLinks` keeps http and https addresses).
- **Text previews**: line numbers, a collapsible JSON and XML tree, search in the file, reading only the first
  2 MiB of a URL source (the source reader has no prefix read), per-record
  `.jsonl` formatting, GFM task lists and bare-URL autolinks, and refusing a
  binary file named `x.txt` at detection rather than at open.
- **3D models**, after this cycle's work (shared scene module, materials and
  textures, skins, point clouds, 3MF, part sizes, IFC properties): glTF Draco
  (through `draco-core`, pinned and its decoder read first) and meshopt (a
  decoder from its specification), counted as unsupported today; triangle
  strips and fans, points and lines, `EXT_mesh_gpu_instancing`; a model past
  `maxTriangles` shown whole at lower detail rather than cut; OBJ: the
  `map_Kd` options `-s`, `-o` and `-t` (read and ignored), the other maps and
  values (`map_d`, `map_Bump`, `map_Ke`, `Ks`, `Ns`, `Ke`), images looked up
  from the `.mtl`'s own folder, a `usemtl` before its `mtllib`, and the names
  of a large OBJ's libraries found from its beginning without sending the
  whole file to the worker again; glTF's other material extensions
  (clearcoat, transmission, sheen, specular, volume, iridescence), texture
  coordinates past the second set, vertex alpha, metallic and roughness
  factors without a map; a glTF shown before its textures are decoded and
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
  skins with more than two joint sets, and morph targets; the Part panel for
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
- **Which PDF reading is the scanner's, decided: a differential test first.**
  The scanner takes a PDF's members (embedded files, the streams signatures run
  on, JavaScript) from exav-unpack's PDF parser and its visible text (link and
  text checks) from hayro-syntax, and the viewer draws it with pdf.js. The
  test `pdf_readers_diff` and the `pdf_readers` fuzz target run each PDF
  through both and compare the streams (by number, with their decoded bytes),
  the script and link strings, and whether the file opens. The repository's
  40 PDFs agree except three image-only files hayro refuses (no page tree).
  On damaged variants exav-unpack's parser now reads what hayro reads, and
  the test's `REPAIRS` table records what is left: hayro drops streams
  exav-unpack emits (an array left open, a malformed hex string, nesting past
  64), so the text of those files is not read while their bytes are scanned,
  and exav-unpack keeps the bytes of a last partial predictor row that hayro
  drops. Open: a value nested past the depth bound is passed over with no
  note on the member (a script or link inside it is not harvested), and
  white space other than one end of line between a `/Length` end and
  `endstream` falls back to the first `endstream`.
- **hayro instead of pdf.js** once it supports encrypted PDFs, blend modes and
  knockout groups: the PDF path would be Rust end to end. Compare pixel output
  against pdf.js on a corpus first.
- **wpd for WebP** (halidecx/wpd, BSD-2-Clause): revisit when it is published
  on crates.io with releases; measure its safe build (no assembly) against
  `image-webp` and `dwebp` on a corpus, and its wasm size.
- **The Office engines refuse a ZIP with bytes after its end record**
  ("ZIP central directory preflight failed"), which `unzip` and most libraries
  read (0.89.3 and 0.89.11). The viewer trims such a tail itself, at the end
  exav-unpack's ZIP reader reports, until the engines read it; a report to
  @silurus/ooxml is written and not filed yet.
- **Pictures of Word pages and slides past 16 million pixels**: the engines
  draw a whole page at most that large (they return a smaller bitmap without
  saying so) and cannot draw a part of one, so a small region of a page is cut
  from a drawing of the whole page and refused as too large past the limit.
  A request to the engines for a sub-rectangle (or a tile size) would lift it.
- **Pictures of an Office document share the viewer's copy**: a second copy of
  the document is parsed for the pictures. `fromDocument`, `fromPresentation`
  and `fromWorkbook` borrow one (a borrowed workbook draws nothing until a sheet
  is gone to); a CSV's pictures are drawn from the XLSX exav-render makes of
  it, which the screen opens too, so the CSV is parsed twice by the engine
  only. Sharing would spare the second parse once the engine documents that
  start-up.
- **A sheet's viewport without a second workbook**: its page is the used
  area, which only the worksheet model says, so the viewport is worked out from
  the second copy once someone reads or subscribes to it. The engine offers no
  extent of the used area on the viewer. For the same reason a sheet's
  `get()` has the last measure and starts the next, and in the sandboxed frame
  every `get()` does (the port is asynchronous): a synchronous read of an
  up-to-date viewport needs the frame's answer to be awaited, which the `Store`
  interface has no place for.
- **The second copy is kept until the session ends**: an idle release would
  spare memory after a one-off picture.
- **`ViewerDialog` for hosts with a form beside the file**: an `aside` and a
  `placeholder` (while a file is chosen), a `title` with no file; the counter,
  arrow keys, download and "open in a tab" are written again by a host that
  keeps its own dialog around `ViewerBody`.
- **Cross-browser e2e, what is left**: Playwright does not report a worker's
  requests in Firefox, so the pdf-decoders ICC and fallback checks skip
  there. A real Safari (Mac, iOS) is to confirm the CAD canvas and
  pictures with `preserveDrawingBuffer` (WebKit's Linux build draws a canvas
  made with `antialias: false` blank without it; Safari on a Mac drew the
  demo's `potsdam.dwg` without it on 2026-11-19). WebKit here lacks relaxed
  SIMD (pdf.js's own OpenJPEG), so its comparison with ours runs in Chromium
  and Firefox only.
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
- **JSON readers**: exav-render has the glTF value-tree reader and the
  `text_view` token printer; a shared strict lexer would remove the second
  grammar (the glTF reader reads numbers more loosely and limits depth to 64).
- **CAD glyphs in Rust**: the glyph atlas, SDF, text layout, text resolution
  and fonts (about 1,150 lines of TypeScript), so that MTEXT is placed with the
  same metrics it is wrapped with (`dwg/metrics.rs`; glyphs are placed with the
  browser's advances today). Costs a font parser, a rasterizer and brotli for
  WOFF2, and a CJK fallback; list the crates against an in-tree reader first.
- **The frame's navigation e2e** could cover a 204 answer and a response that
  never ends (routes in `frame.spec.ts`; the ping ends a frame whose new
  document never answers).
- **@silurus/ooxml: two pages drawn at once come back mixed** (an upstream
  report to file; 0.89.3). `DocxScrollViewer` asks its render worker for the
  page in view and the next one in the same instant (`renderPage` for page
  index 0 and 1, `overscan` default). In some interleavings, seen in the
  WebKit Playwright build inside the sandboxed frame, about one run in two
  under load and never with one request in flight, the bitmap answering page 0
  holds the drawing of page 1 (the DOM text layer is right): the first page
  shows the second page's text. Each request has an `OffscreenCanvas` of its
  own, so the mix is inside the worker, not in the canvases (the exact line is
  not found). A document of two pages, the second after a page break, reproduces it.
  The viewer works around it (`ts/office/serial.ts`: one `renderPageToBitmap`
  at a time for each document, `overscan` kept); remove that when a fixed
  version is the minimum. With it, 1 run in about 110 still shows the wrong
  page (10 in 30 without): a second cause, not found.

## CI

- **Tests that time the work, what is left**: the cost tests count the work
  and bound the count by the input's size (under `cfg(test)`, or in
  exav-unpack through the `work` counts of `test-util`); where the guard is a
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
- **Fuzz smoke run**: CI's `fuzz-smoke` runs 28 of the 53 fuzz targets for 60 s
  each; `make lint` and CI compile all of them.
- **Build paths in released files, what is left.** The remap
  (`scripts/build-flags.sh`) and the gate (`scripts/check-build-paths.py`)
  are in place; the release workflow's viewer steps and the Windows and
  cross/musl legs of the remap have not run yet (check the first tag's run).
  `@silurus/ooxml`'s `docx_parser_bg.wasm`, `pptx_parser_bg.wasm` and
  `xlsx_parser_bg.wasm` hold their CI runner's cargo registry path, and
  pdf.js's worker names a virtual `/home/web_user`: the gate lists those four
  with `--except` (release.yml, `scripts/stats.py`). Cargo's `trim-paths` in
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

## Robustness

- **Limits per format.** A count limit could take one value for all formats
  plus overrides by format name, in the `--partial-as` syntax:
  `--max-members 10000,ntfs=1000000`. A volume of a million files and a ZIP
  of a million members are not the same risk, and one value has to fit both.
  Candidates: `--max-members`, `--max-object-bytes`, `--max-extracted-bytes`.
  A format name exav does not know is refused, as `--partial-as` refuses an
  unknown category. The names would be those of `formats/registry.json`.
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
- **A stored RAR member's CRC with `checksums`.** The in-place reader copies a
  stored member where it lies and does not check its CRC, where the reader
  that held it did.
- **A `.lzma` file cut short loses its last bytes.** It is read with
  `SansIo` (`LzmaStream`, the decoder `lzma-rust2` offers without I/O), which
  does not decode the symbols of the last bytes it was given, and reported as
  not fully examined. Only LZMA2 (7z, Inno) and the `.lzma` file still use it;
  the other LZMA streams go through the deferred reader.
- **A ZIP read without its central directory takes a member's short stream
  for a cut.** A member found by its local header whose data runs to the end
  of the file and whose decoder runs out of input there is taken as cut by the
  end of the file, so it passes `exav-unpack -t` with what decoded, nothing
  for a PPMd stream of fewer than 4 bytes (7-Zip: data error; with a central
  directory exav says "PPMd stream truncated"). Nothing is hidden from the
  scan, which scans what is there. The local sizes cannot be trusted as the
  central directory's are, which is why the rule exists; telling the two
  apart is left.
- **ZIP central headers read otherwise than `unzip` reads them.** A header
  that leaves a size or an offset at 0xFFFFFFFF with no ZIP64 field opens
  with that value (a member of 4 GiB, listed twice; or an offset that makes
  it unreadable), where `unzip` takes the local header's sizes. An end
  record's entry count is the entries on its disk, `unzip`'s the total. A
  Unicode path field of version 2 is applied and an extended timestamp whose
  flag bit 0 is clear is read; `unzip` ignores both.
- **XDP, what is left**: the chunk scan finds `<chunk>` without a namespace
  prefix only, and copies a chunk's text before it checks the budget (bounded
  by the input); a UTF-16 XDP is transcoded whole, outside the budget too.
- **XFS and btrfs images are not opened**: typed `data`, their files unread,
  the scan `OK`.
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
  upstream's fix (`vendor/zenjxl-decoder/EXAV.md`), as upstream's main branch
  does; the sweep can take JPEG XL once the workspace builds a release with it.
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
- **`?max-connections=` on a clamd address under the pool** is not read: the
  worker count bounds the connections over all the addresses. Counting per
  address would need the count in the memory the workers share.
- **ICAP `lingering_close`** reads up to 4 MiB with the per-read timeout after
  a connection ends by idle timeout.
- **The memory of the ICAP child is outside the pool's sizing.** It holds up to
  `?max-connections=` times `--spill-threshold-bytes` while objects arrive, and
  the start-up division of the host's memory between the workers
  (`--max-process-bytes`) leaves nothing for it; the
  [sizing page](/scanner/guides/sizing/#adding-icap) has the operator take it
  from the workers' share by hand.
- **Names that are not UTF-8, still as text** on the clamd side: the archive
  name in a split set's `(in <set>)` (exav-core takes a set's names as
  `String`; the parts themselves are opened and named by their bytes), a walk
  error's reason, and the client's labels for `--send-as contents|fd`, stdin
  and `EXINSTREAM MULTI`.
- **The HTTP client resolves a host on a thread of its own** (ureq, for its
  timeout). One stuck in `getaddrinfo` past the 300 s timeout of the initial
  `--auto-update` fetch would still be running when the updater child and the
  workers are forked.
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
- **ClamAV hash signatures on unpacked programs (0.0.5)**: exav and clamscan
  both unpack ASPack, MEW, Upack and yC programs and scan the result, but each
  lays out the unpacked file its own way (section starts, the rebuilt import
  table), so a signature that hashes the whole unpacked file or one of its
  sections matches only clamscan's bytes. On 118 packed samples clamscan
  detected none through such a hash (all patterns; exav finds 117 of its 118).
  To do: rebuild as clamscan does, MEW, Upack and yC first, from its output
  alone (black box); the import table section differs in every sample.
- **An MZ file with a PE signature whose headers do not parse** is read as not
  a PE (reported by `--detect broken` only).
- **YARA rules yara-x 1.25 compiles and exav refuses**: `.len()` on a module
  string (`pe.sections[0].name.len()`), `dotnet.resources[].length`,
  `dotnet.assembly.culture`, `dotnet.typelib` and `dotnet.classes`. Each is a
  compile error, not a wrong answer.
- **YARA rules nested more than 10 parentheses deep** are refused before
  they are parsed, and with them every rule of the same source: the parser
  took about 2^d steps to refuse an error inside `d` open parentheses.
  yara-x-parser 1.25 no longer does (a 15-deep fixture: 4.0 s with `yr`
  1.23, 0.06 s with 1.25) and refuses deeper ones itself (`yr` 1.25 takes
  495 parentheses, and 99 nested operators). No file of the 2,344 in the
  rule corpus is refused today (the deepest is 9). Once exav-core requires
  1.25, the cap can rise, as far as the compile after the parser stays
  within a small stack.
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
- **Mail typed by its first line**: a text file of 256 MiB or more that starts
  with a mail magic, or holds a pair of header lines at a line start, and has
  no empty line after it, is `LIMITS-EXCEEDED` ("a header block is over the
  buffer limit").
- **ARJ headers**: at the start of a file the main header is taken by its shape
  and the header CRC-32s are read through. An archive carved out of another
  file keeps the CRC-32 of its main header and file type 2, so one with a wrong
  CRC-32 behind other bytes is not opened, where ClamAV would open it. A header
  size field a few bytes off, which ClamAV reads past, is not.
- **Codec reach under `--clamav-compat`**: ZIP methods 1, 2, 14, 95, 98, 7z
  BZip2, Deflate and Delta, EGG LZMA, AZO and solid, DMG xz and lzfse, UDF-only
  ISO, RAR5 carving and begin-base64 uuencode are opened under compat and not by
  clamscan; a per-codec switch has to live in the readers.
- **7z**: the first CRC'd member of an encrypted folder is decoded twice (to
  choose the password, then to scan).
- **RAR sets, what is left**: the join does not read the end block's
  "another volume follows" flag, so a set missing its last volume whose last
  given volume ends between members joins as whole; and a compressed member
  that goes on in a volume not given is reported, not decoded as far as it
  goes (the reader skips members flagged as continuing).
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
- **Carved candidates with no end record read the rest of the file again
  (0.0.5)**: the search for the end records of carved ZIP candidates
  (`ArchiveLens`), which also finds the local headers that tell a ZIP magic met
  by chance from an archive, reads from the first candidate to the end of the
  object after the scan's own read: 0.8 more reads of a 512 MiB file with one
  such magic near its start. In 0.0.5 the shared read feeds it, as it feeds
  carving, with a test that the two ways carving is fed find the same. A
  candidate that is walked (a directory or local headers) is still read to the
  end several times by the ZIP reader (its backward search for an end record,
  the local-header overlap check, the member names, the base64 search of its
  text): 32 candidates in a 512 MiB object take 46 s, the object alone 6.5 s.
- **ZIP magics met by chance and the carving cap**: a ZIP candidate is taken
  on its four bytes, so magics that hold nothing count toward
  `--max-carved-archives`; 33 of them (about 130 GiB of random data) make the
  file `LIMITS-EXCEEDED`. Telling them apart in carving needs the search above
  fed by the shared read.
- **Carving's next ZIP entry**: after taking a ZIP candidate, carving leaves
  out a magic exactly where its local header says the next entry starts, the
  entry its walk reads. That place is taken from any header, one the salvage
  would not take included; take it only from a header the salvage takes.
- **`ByteSpan` for the scanner**: `rejoin_byte_split` still holds the parts of
  a byte-split set in memory.
- **Members the scanner skips that the readers emit**: an MBR entry from sector
  0 and a Mach-O slice from offset 0 are the container itself; skip them in the
  readers.
- **Buffers that double**: exav-render's vendored TIFF decoder reads strips with
  `take(n).read_to_end`, which doubles the buffer up to twice the strip (the
  `image` feature builds without exav-unpack's `read_capped`, which the
  office converters use).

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

- **The site's build**: `npm audit` in `www` reports `css-what` (7 moderate,
  through astro's `svgo`), with no patched release; it only concerns the
  site's build. To look at again with the next astro.
- **Pillow 13.0.0's pass order**: its `resize()` now runs the vertical pass
  first when the height shrinks by more than twice the width's shrink (12.3.0
  did only past 100 times). exav-imagehash follows 12.3.0; following 13.0.0
  changes the hash of such pictures in rare pixels and means regenerating the
  reference values. Stays on 12.3.0 until a reason to move.
- **wasm-bindgen in step**: 0.2.130 in the root, fuzz and unpack-wasm lock
  files, 0.2.129 (the CLI's) in the viewer and the workflows; the pin says
  they move together. The next early pass.
- **Upstreams to take at the 0.0.5 early pass** (from the first upstream check
  of the release step): fancy-regex 0.21.0 re-vendored, with exav's own
  changes re-applied (the optimizer guard, the saturating size analysis, the
  work accounting); the viewer's zenjxl-decoder moved to a snapshot of its
  main branch or its next release (494 commits since 0.3.10, 151 of them
  fixes); Inno Setup's BlackBox installers (5.3.10.1, 5.4.2.1, 5.5.0.1),
  which are reported unrecognised.
- **Audited `unsafe`, and a `simd` feature (0.0.5)**: a class of dependency
  whose `unsafe` is audited, recorded in `docs/dependencies.toml` beside the
  pins, switches and vendored copies (crate, exact version, its sites, how
  they were checked: a reason for each site, compile-time assertions where
  the fact is a layout, Miri over its own tests where Miri runs it), pinned
  with `=` so that a new release is a review of its diff, which
  `scripts/deps-review.py` flags. The raw `unsafe` counts stay reported
  everywhere; the target becomes zero unaudited `unsafe` in exav-core's tree.
  First crate: fearless_simd (about 112 `unsafe` tokens, 99 sites, in
  1.3.0: the CPU feature tokens taken after their run-time or compile-time
  check, the `SimdPod` casts, the per-architecture wrappers; its wasm level
  has none), which the hayro renderer's vello_cpu is built on, and which the
  PDF text builds already compile (1.2.0, through hayro-jbig2). Rust as of
  December 2026 does not take it to zero: `#[target_feature]` functions are
  safe since 1.86 and most `core::arch` intrinsics since 1.87, but calling a
  target-feature function from a plain one needs `unsafe` on every
  architecture but wasm32, even after run-time detection; struct target
  features (RFC 3525) are not implemented; safe transmute (`TransmuteFrom`)
  is unstable and cannot replace the `SimdPod` casts; `std::simd` is
  unstable. On stable, about 10 to 12 sites are the floor, with a fork or
  upstream changes (the feature tokens nested, NEON's interleaved loads by
  shuffles at some cost); the rest is what the audit covers. Then a top-level `simd` feature in
  exav (off by default) that turns on the SIMD paths of the dependencies that
  have one, each a `[[switch]]` of the register, with the speed it brings
  measured by the stats script. In the viewer's wasm modules SIMD can be on
  whatever the native default: a fault in a module stays in its linear memory
  and its worker, and the frame and the sink checks bound what its output can
  do; wasm SIMD (`simd128`) is chosen at compile time, not detected at run
  time, and a module built with it does not load in Safari before 16.4, so
  either the viewer states that floor or it ships a second build of each
  module and picks one by a feature check. The WASI build of exav-core is a
  scanner: its verdicts are what a fault would change, so it follows the
  native default.
  The research, asked again for 0.0.5 on 20 December, before any switch is
  turned on:
  - where SIMD pays in exav: the speed each switch brings, by the stats
    script (base64's `simd-unsafe`, zlib-rs, moxcms and hayro's image
    decoders, encoding_rs's `simdutf8`, zenjxl-decoder, vello_cpu for the
    drawing path above), beside memchr's, which is on today;
  - the ways to get it with the least unaudited `unsafe`, compared on the
    same kernels: fearless_simd enabled and in the audited class; the other
    crates (pulp, wide, safe_arch, `multiversion`); `std::simd` on nightly;
    and no run-time detection at all, the level chosen at build time (NEON
    is in the ARM64 baseline, `simd128` for wasm, an x86-64-v3 build beside
    the baseline one), where loops the compiler vectorizes and the safe
    intrinsics need no `unsafe` at the call;
  - for each, the `unsafe` left in exav-core's tree, the wasm sizes and the
    upkeep, and which of them a stats run shows worth it.
- **Anneal, proofs of Rust code in Lean 4 (0.0.5, research)**:
  https://github.com/google/anneal (BSD-2-Clause, Apache-2.0 or MIT; alpha by
  its own README, no release yet) checks that Rust code, `unsafe` included,
  has no undefined behaviour and meets contracts written in Lean 4
  (`cargo anneal verify`, with a receipt of what is proven, assumed or wrong).
  To find out: whether it reaches what exav would want proved (the 62 `unsafe`
  tokens of exav's own code in 0.0.4, the audited sites of the item above, the
  limit accounting that must never overflow or be skipped, the readers' offset
  and index arithmetic), and what it costs (the Lean toolchain in CI, the
  proof written per function, how proofs follow changes to the code).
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
  `#[link_section]`, `global_asm!`). Done this cycle: base64 without
  `simd-unsafe` (8 keywords fewer), delharc with `no-unsafe-assertions` (30
  fewer; LHA decodes 5 to 15 percent slower). regex-automata is asked for
  without `dfa`, but bstr's default `unicode` feature (yara-x-parser takes
  bstr with its defaults) keeps `dfa-search` on, so its 27 keywords go with
  bstr. HMAC and PBKDF2 are exav's own (`hmac`, `pbkdf2`, `cmov` and
  `ctutils` gone: 122 keywords). ELF is read through the `elf` crate (none in
  `elf`). The `zip` crate dropped (every ZIP reading and writing is exav's own:
  2 crates and 57 keywords fewer in the scanner's default tree, 5 and 523 in
  the browser builds). PE on exav's own reader (goblin, scroll and plain
  gone). Later, by keywords removed per line written: the
  YARA parser vendored without rowan, indexmap and bstr; the hashes and AES
  in-tree (plain Rust is slower where the CPU has SHA or AES instructions:
  measure on x86-64 first); the image decoders vendored; the encodings
  in-tree; LHA on exav's own reader (delharc, chrono, iana-time-zone); ruzstd
  vendored with a safe window; flate2 to miniz_oxide, crc32fast, num-traits.
  The regexp prefilters (memchr, aho-corasick) are the hard core and need a
  safe prefilter first. A feature reachable only through another crate's
  manifest (simd-adler32 through flate2 and png, moxcms through `image`) is a
  vendoring decision, not a switch.
- **The stats page and the feature switches**: `scripts/stats.py` and `make
  deps-review` count the same tokens (`scripts/rustlex.py`), but the stats page
  counts each dependency whole, so code behind a feature the binary leaves off
  (`base64`'s 20 tokens, `delharc`'s 4) counts there, where `make deps-review`
  also prints the count without it. Read the register's `[[switch]]` entries in
  stats.py too, or keep the page as it says it counts.
- **The release timings against the previous release only (0.0.5)**:
  `stats.py candidate` and `bench` time every release, so each release makes
  the run longer. Time clamscan, the previous release and the new one, 9
  rounds (each engine in each place 3 times), and place the new version's
  figures from the previous release's stored ones by the ratio measured in
  the same run. Worse means more than 2% worse, as now.
- **The HTTP and TLS stack, compared (0.0.5)**: ureq, rustls and `ring` are
  the only C and assembly in the tree (the `http` features, exav-update, the
  Docker image), and ureq 3.6 moved its default provider to aws-lc-rs (kept on
  `ring` in code since 0.0.4, though rustls 0.23.48, which ureq 3.6 needs,
  deprecates that provider: it has no post-quantum key exchange, and puts
  secp384r1 before x25519). Compare what the two uses (scanning a URL, the
  database download) could be built on: HTTP clients (ureq, minreq,
  attohttpc, hyper's client, reqwest's blocking one) and TLS (rustls with
  `ring` or aws-lc-rs, the pure-Rust providers, the system's TLS through
  native-tls), each by crates, `unsafe`, C and assembly, size in the binary,
  maintenance and audits, and the features exav needs (redirects, timeouts,
  proxies, the address guard of `source.rs`, gzip). A pure-Rust provider would
  remove the C once one is mature and audited. With it: the range requests of
  `source.rs` send ureq's `Accept-Encoding: gzip`; a server that answers with
  the object gzip-encoded takes the range from the compressed form, which ureq
  then tries to decompress, so the bytes are not the object's at that offset.
  A range request should ask for `identity`.
- **fancy-regex back to a dependency**: 0.20.2 has the two pull requests the
  vendored copy was taken for, two of exav's own fixes and the seven later
  upstream fixes the copy now carries (README of `src/fancy_regex/`). What is
  left is the saturating size analysis, whose test panics inside 0.20.x, the
  optimizer guard for `(?:a+b?a*)+` (still unsound in 0.20.2), and the work
  accounting of `--max-regex-steps`, which would have to live outside the
  engine. Two upstream reports are written and not filed. Then follow the
  README's steps back; that also drops `matches`, `quickcheck` and the direct
  `bit-set`.
- **fancy-regex: a variable lookbehind with a hard part does not build**
  (a single high byte such as `\xe9`, a back reference inside it): the scan is
  marked incomplete, not clean. The hard variable lookbehind of 0.20 (upstream
  PR 286, then 331) would run them; a re-vendor of 0.20.2 brings both.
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
- **`yara-x-parser` costs 12 crates** (`rowan`, `logos`, `hashbrown` 0.14,
  `rustc-hash` 1.x, `bstr`...; 416 `unsafe` keywords) for a parser whose AST
  the in-tree engine then lowers. An in-tree YARA parser is the only way out
  and a large one.
- **`chrono` is unmaintained (RUSTSEC-2026-0543, ignored in `deny.toml`).**
  `delharc` 0.8.0 needs it for LHA timestamps, with no feature to leave it
  out, and exav-unpack's CLI uses it for local times. Its maintainer points to
  `jiff`. The CLI keeps chrono while delharc needs it (moving it alone would
  add a crate and remove none); both go with LHA on exav's own reader.
- **`paste` is a `deny.toml` ignore**: it is unmaintained, build-time
  only, and comes from `zenjxl-decoder-simd`'s `simd_function!`, which expands
  to `paste::paste!` in the decoder. Dropping it means copying that 9,000-line
  crate (and rewriting the macro) for no change in the module; not worth it
  until the macro changes upstream. It has: zenjxl-decoder's main branch uses
  `pastey` instead (commit 803d6ab, for its unreleased 0.4.0), so the ignore
  goes with that release.
- **`mail-parser` stays on 0.11.** 1.0 is a rewrite that needs Rust 1.98 and
  adds SIMD `unsafe`, `encodify` and a hard `simdutf8` dependency.
