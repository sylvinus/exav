// The wasm modules this package builds, written once. Read by build-wasm.sh
// (through the commands at the end), build.mjs, check-wasm-imports.mjs and
// size-tables.mjs. A test (wasm-modules.test.mjs)
// checks the places that cannot read it: Cargo.toml's features, the engines
// of the frame (ts/frame/engines.ts) and the imports of the workers.
//
//     node scripts/wasm-modules.mjs features     # the features to build, one line
//     node scripts/wasm-modules.mjs cap <feature>   # its memory cap, in bytes
//
// Per module:
// - feature: the Cargo feature that builds it; its files are exav_viewer_<feature>
//   (dashes as underscores).
// - maxMemoryMiB: the most linear memory it may grow to. Past it an allocation
//   fails, the module traps, and its worker reports the file unreadable, instead
//   of a decoder taking the tab's memory. Set at link time (`--max-memory`) and
//   checked on the built module.
// - imports: what it may import besides wasm-bindgen's plumbing (check-wasm-imports.mjs).
// - why: what its code is, for that check's report.
// - opens: what it opens, for the size table of the documentation.
import { pathToFileURL } from "node:url";

/** @type {readonly {feature: string, maxMemoryMiB: number, imports?: readonly string[], why: string, opens: string}[]} */
export const MODULES = [
  {
    feature: "image",
    // The default decode limit is 256 MiB of RGBA; the file's bytes, the decoded pixels and their RGBA copy are held at once.
    maxMemoryMiB: 1024,
    why: "exav-render's image decoders",
    opens: "TIFF, BMP, ICO, PNM, QOI, DDS, farbfeld, HDR, JPEG 2000, JBIG2, JPEG XL, camera RAW",
  },
  {
    feature: "dwg",
    // The largest real drawing measured (14 MB, 75 layouts) peaks at 1.2 GiB.
    maxMemoryMiB: 2048,
    why: "exav-render's DWG and DXF engine",
    opens: "DWG, DXF",
  },
  {
    feature: "model",
    // The file, its index, and the meshes twice (the scene and the buffers handed over) for the default 6 million triangles fit in 1.5 GiB.
    maxMemoryMiB: 3072,
    // `parseGltfWith` takes the names of a glTF's buffer files as an array of strings: wasm-bindgen reads each and drops the reference it made.
    imports: ["glue.__wbg___wbindgen_string_get", "glue.__wbindgen_object_drop_ref"],
    why: "exav-render's IFC, STEP, STL and glTF meshes",
    opens: "IFC, STEP, STL, OBJ, PLY, glTF",
  },
  {
    feature: "threemf",
    // The package's model parts inflated (up to the viewer's `maxExtractedBytes`), the meshes twice (the scene and the buffers handed over) for the default 6 million triangles, and the points and triangles kept for the figures.
    maxMemoryMiB: 3072,
    why: "exav-render's 3MF meshes, with exav-unpack's ZIP reader",
    opens: "3MF",
  },
  {
    feature: "text",
    // A file read is at most 2 MiB; its tree is bounded at 100000 nodes and is written out once as JSON; so are the lines of a JSON, XML or diff file, at most 50000 of them.
    maxMemoryMiB: 256,
    why: "exav-unpack's rule for reading a file as text, exav-render's Markdown reader and its JSON, XML and diff lines",
    opens: "Every text file (its encoding, and whether it is text), Markdown, JSON, XML and diffs",
  },
  {
    feature: "dicom",
    // The file, its inflated data set (512 MiB by default), a decoded frame (512 MiB by default) and its RGBA.
    maxMemoryMiB: 2048,
    why: "exav-render's DICOM reader and its picture decoders",
    opens: "DICOM files",
  },
  {
    feature: "invoice",
    // The file (32 MiB by default), its UTF-8 copy, the tree (512 MiB by default) and the page's JSON.
    maxMemoryMiB: 1024,
    why: "exav-render's reader of electronic invoices",
    opens: "UBL, CII, ZUGFeRD 1.0 and FatturaPA invoices",
  },
  {
    feature: "sheets",
    // The file, and the workbook and the XLSX the converter counts against its own limit (1 GiB by default, ts/office/sheets.ts).
    maxMemoryMiB: 2048,
    why: "exav-render's XLS, ODS and Numbers converter",
    opens: "XLS, ODS, FODS, Numbers, SpreadsheetML 2003, HTML tables, SYLK, to XLSX",
  },
  {
    feature: "slides",
    // The file, and the presentation and the PPTX the converter counts against its own limit (1 GiB by default, ts/office/slides.ts).
    maxMemoryMiB: 2048,
    why: "exav-render's PPT, ODP, Keynote and ODG converter",
    opens: "PPT, ODP, FODP, Keynote, ODG, Visio (VSDX), to PPTX",
  },
  {
    feature: "docs",
    // The file, and the document and the DOCX the converter counts against its own limit (1 GiB by default, ts/office/docs.ts).
    maxMemoryMiB: 2048,
    why: "exav-render's DOC, ODT and RTF converter",
    opens: "DOC, ODT, FODT, RTF, Pages, to DOCX",
  },
  {
    feature: "table",
    // A CSV, at most 64 MiB (ts/office/table.ts), with the text and the XLSX made of it.
    maxMemoryMiB: 256,
    why: "exav-render's CSV reader and XLSX writer",
    opens: "CSV, TSV, to XLSX",
  },
  {
    feature: "office-docx",
    // The file, its parts inflated (up to `maxExtractedBytes`), the laid-out document, its fonts and one picture.
    maxMemoryMiB: 2048,
    why: "exav-office's Word engine",
    opens: "DOCX",
  },
  {
    feature: "office-xlsx",
    maxMemoryMiB: 2048,
    why: "exav-office's spreadsheet engine",
    opens: "XLSX",
  },
  {
    feature: "office-pptx",
    maxMemoryMiB: 2048,
    why: "exav-office's presentation engine",
    opens: "PPTX",
  },
  {
    feature: "sniff",
    // It gets the first 64 KiB of a file, or the end of one (its central directory mostly), and lists the members; and a compound file whole, its directory being anywhere in it: one that does not fit is not recognised and goes to the external converter.
    maxMemoryMiB: 256,
    // `names` and `contentTypes` hand an array of strings out, which wasm-bindgen builds in JS.
    imports: ["glue.__wbindgen_generic"],
    why: "exav's detection of what a file is, exav-unpack's ZIP reader for a ZIP's central directory",
    opens: "What a file is, from its first bytes (exav's own detection), a DOCX, XLSX or PPTX's ZIP directory (exav-unpack's ZIP reader), and which Office formats a compound file or a ZIP is",
  },
  {
    feature: "pdf",
    // The file, the page's scene and its caches (512 MiB each by default), the decoder of one picture and the pixels of a tile: a page with large pictures has peaked at 1.4 GiB. The limits together can pass this cap: the module then traps, and its worker is replaced.
    maxMemoryMiB: 2048,
    // `performance.now`, for the time limit and the slices.
    imports: ["glue.__wbg_now"],
    why: "exav-render's PDF engine",
    opens: "PDF",
  },
];

/** The module's file name without its extension: `exav_viewer_office_docx`. */
export const baseName = (m) => `exav_viewer_${m.feature.replaceAll("-", "_")}`;

/** The pages (64 KiB) a module may grow to. */
export const maxPages = (m) => (m.maxMemoryMiB * 1024 * 1024) / 65536;

/** The files of wasm/ a build makes: each module's glue and wasm. */
export const wasmFiles = () => MODULES.flatMap((m) => [`${baseName(m)}.js`, `${baseName(m)}_bg.wasm`]);

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [command, feature] = process.argv.slice(2);
  if (command === "features") console.log(MODULES.map((m) => m.feature).join(" "));
  else if (command === "cap" && MODULES.some((m) => m.feature === feature)) console.log(MODULES.find((m) => m.feature === feature).maxMemoryMiB * 1024 * 1024);
  else {
    console.error("usage: wasm-modules.mjs features | cap <feature>");
    process.exit(2);
  }
}
