# Architecture

How the crates fit together, where each file format is read, and the rule that
keeps one format from being parsed twice. The format list itself is
`formats/registry.json`, from which the format matrix of the documentation is
generated.

## Crates

| Crate | Role | Depends on |
|---|---|---|
| `exav-unpack` | Opens containers within bounds: detects a format, walks the members of an archive, a disk image or a document, and holds the readers of the file formats (see below), the PE reader aside. Memory-safe, no C. | `exav-pe-emu`, for the PE reader; with the `pe-emu` feature, for the emulator too |
| `exav-render` | Turns a file into something to draw: images into pixels, drawings and models into geometry, office documents into XLSX, PPTX and DOCX. Also the text a reader sees, for the scanner. | `exav-unpack` |
| `exav-imagehash` | Perceptual hashes of the pixels `exav-render` decodes, equal to ClamAV's. | `exav-render` |
| `exav-core` | The scanner: signature databases, pattern and hash matching, YARA, the bytecode interpreter, the scan of every object that comes out of `exav-unpack`. | `exav-unpack`, `exav-pe-emu` (the PE reader only), `exav-x86`; optionally `exav-render` (text views) |
| `exav` | The CLI and the clamd and ICAP daemon around `exav-core`. | `exav-core` |
| `exav-grep` | Search inside archives. | `exav-unpack`; optionally `exav-render` |
| `exav-update` | Fetches signature databases. Kept apart so that the scanner links no TLS. | none |
| `exav-pe-emu` | The PE reader (headers, where an address in memory is in the file, the import, export and resource tables), and, behind its `emu` feature, the emulator that runs the stub of a runtime-packed PE. | `exav-x86`, for the emulator only |
| `exav-x86` | Decoder of x86-32 instructions, for the emulator and the bytecode `disasm_x86` API. | none |
| `exav-unpack-wasm` | `exav-unpack` for the browser. | `exav-unpack` |
| `exav-viewer` | The WebAssembly modules of `@exav/viewer` (images, drawings, models, office conversion), built from `exav-render`, and the TypeScript viewer around them. | `exav-render` |

The arrow only points one way: the readers are at the bottom, and what draws
or scans sits above them.

## The rule: one reader per format

A format is read by one piece of code, whatever asks. Two readers of the same
bytes can disagree, and a scanner that sees one thing where the viewer shows
another is an evasion. So:

- A **reader** is a module of `exav-unpack` that turns bytes into the format's
  own structures and nothing else: none of the scan's state (its `Budget`, its
  member count, its depth), no model of a document. The limits it needs come in
  as arguments (a stream is read with a cap), it never reads past its input,
  and it never allocates by a count the file declares. It is public, so that
  `exav-render` uses it.
- The **scanner's adapter** sits on the reader in `exav-unpack`: it walks the
  structures, charges the scan's budget, names the members, and reports what it
  could not read.
- The **converter's adapter** sits on the same reader in `exav-render`: it
  builds the model of a document and writes it as XLSX, PPTX or DOCX.

The one reader that is not a module of `exav-unpack` is the PE reader,
`exav_pe_emu::pe`. The emulator has to read a PE, and the emulator is below
`exav-unpack` (which depends on it, optionally), so the reader is in its crate,
always built and with no dependency; the emulator and what it needs
(`exav-x86`, `rustc-hash`) are behind the `emu` feature, which only
`exav-unpack`'s `pe-emu` turns on. The scanner, the unpacker and the emulator
read the headers, the maps from an address in memory to the file, and the
import, export and resource tables with it.

Readers that exist today:

| Module (`exav_unpack::`) | Format | Used by |
|---|---|---|
| `cfb` | OLE2 compound files (Word, Excel, PowerPoint 97 to 2003, Publisher, Visio, MSI, the package of an encrypted OOXML file) | the scanner (`ole`), every legacy converter |
| `biff` | BIFF, the records of Excel 2 to 2003: the record stream (CONTINUE joined), the workbook tables formulas need (sheets, names, external references) and the formula tokens, written as Excel writes them (`=EXEC("calc")`) | the scanner (Excel 4.0 macro sheets), the XLS converter |
| `charset` | Text in a code page, by its Windows number or by AutoCAD's name for it: one table of the pages, ending in `encoding_rs` or in the tables of our own | the BIFF reader, the office converters, the drawings' strings |
| `fib` | The file information block of a Word 97 to 2003 document (the flags, the lengths of the parts of the text, the pairs that locate the table stream's structures) | the scanner (the encryption flag), the DOC converter |
| `officeart` | OfficeArt records (the 8-byte header PowerPoint's records share), property tables, shape trees, pictures | `ppt` (the scanner), the DOC, XLS and PPT converters |
| `ppt` | The records of a PowerPoint stream: the objects a presentation embeds | the scanner |
| `html` | HTML as tokens (html5gum), and a page's bytes as text in the encoding it names | the scanner's text view, the spreadsheet and text document converters |
| `offcrypto` | Excel workbooks with a password: RC4, RC4 CryptoAPI, XOR | the scanner, the XLS converter |
| `package` | The parts of a ZIP package (OOXML, OpenDocument, iWork) by name, Stored or Deflated, opened and decoded as the scanner's walk does | the ODF, Pages, Numbers, Keynote and Visio converters |
| `rtf` | The RTF tokenizer | the scanner (embedded objects), the RTF converter |
| `xml` | XML on quick-xml: the tokenizer configured one way, the text and the references read one way, and a bounded tree of elements | the scanner's text views, the office converters |
| `dxf`, `dwg` | AutoCAD drawings | the scanner (embedded payloads), the drawing model of `exav-render` |
| `raw` | The pictures a file stores: JPEG streams and the Exif thumbnail and multi-picture index of a JPEG, TIFF directories (each also as a TIFF file of its own) and the camera RAW families (CR3, CRW, RAF, X3F, MRW and the TIFF-based ones), with the previews each carries. The reader lists them lazily and tells what the search costs (`Cost`) to whoever asks, so the scanner counts members and charges bytes, and the viewer keeps its own bounds | the scanner (`Format::Jpeg`, `Tiff` and `Raw`: every picture is a member), the preview of a RAW file in `exav-render` |
| `elf` | The ELF file header and its two header tables, on the `elf` crate: where the image ends, the anchors of a signature (`EP`, `Sn`), whether the headers hold together, whether the section table was stripped | `exav-core` (the anchors, `--detect broken`, the YARA `elf` module, which decodes the rest of the records with the same crate through this module), the search for an archive after the image |
| `text` | The text of HTML, the XML parts of office files and PDF | the scanner's text views, `exav-render`'s `text` |

A ZIP's directory is found the same way by every reader of it: one scan of the
file's end (`EndScan`, with `EndRecord` for the end record found) gives the end
records, the last first, and `EndRecord::directory_start` and `origin` say
where the directory and the archive begin. The extraction's walk, the check
for an archive after other bytes, the sniff of a ZIP that does not start with
a local header and the end of an archive in a carved file take their
candidates from it.

The readers sit behind the same Cargo features as the formats, and
`exav-render` turns on the ones its converters need (`exav-unpack/ole`,
`html`, `offcrypto`, `rtf`, `xml`, `zip`), so a build of one converter links
only those.

## How a file is read

**Detection.** A format is named from the file's first 4 MiB, its end, and
the places its structure names (the bytes after an executable's image, a
resource), never from a search through all of it: on a large file of any
kind a short marker turns up by chance, and the read costs the whole file.
The probe `detect` hands the checks holds only those places
(`detection_reads_the_start_the_end_and_the_places_the_structure_names`
checks the bytes read). Carving embedded executables and archives, which
looks through all of a file, finds members and does not name its format.

**Scan.** `exav-core` hands a file to `exav_unpack::walk`, which names the
format and yields the members one at a time (decoded as they are read where the
format allows). Each member is scanned as an object of its own, and the
members of members the same way, within the budget of the scan. A document that
has a text view is scanned as its text too. A format that is recognised and not
opened is reported, never passed as clean.

**View.** The viewer picks the plugin by the file's name and type, and by its
first bytes where it holds them: exav's own detection (`exav-unpack`'s
`detect`, `exav-render`'s image detection and the models' readers, `is_ply`,
`is_glb` and `is_ifc`) runs in `exav_viewer_sniff`, a WebAssembly module in a
worker, and the registry test checks its answers against
`formats/registry.json`. What a file is to each office converter is told there
too, by the `detect` of `exav-render`'s `sheets`, `slides` and `docs` (`officeFormat`),
from the container (`officeKinds`) and the file's start; the scanner's text
view types the flat files by the same rules. It then hands the bytes to the WebAssembly module
built from `exav-render` for that kind of file: pixels for an image, geometry
for a drawing, a DOCX, XLSX or PPTX for an office document. The viewer draws
those. Archives are listed through `exav-unpack-wasm`.

## Budgets

The scan counts members, bytes and depth in `exav_unpack::Budget`, plus
key derivations over the whole scan (`kdf`). The converters of `exav-render`
count the paragraphs, cells or shapes of a model and an estimate of the memory
it takes, in one `Budget` and one `Limits` (`common/limits.rs`) for the three;
the cost of an element of each model is counted next to the model
(`docs/cost.rs`, `sheets/cost.rs`, `slides/cost.rs`). The estimates follow the
size of the model's types, so that a limit a host sets is a limit on memory.
The XML tree (`exav_unpack::xml`) tells the memory it builds to the budget as
it grows, and drawings are read within `cad::limits_within(memory)`, so a
document made of many tiny elements costs what its tree takes, not a multiple
of its bytes.

## Where the same format is still read twice

The JSON of glTF and of the text view (`docs/BACKLOG.md`).

## Testing the readers

Each reader has unit tests with the vectors of the format's own specification
or of real files, and the test inputs of the other side are built with an
independent writer where one exists (the `cfb` crate writes compound files for
the tests of `exav_unpack::cfb`; `offcrypto::encrypt` is written from the
specification apart from the decryptor). Every defect found in a reader gets a
test that fails without the fix.
