---
title: File viewer
description: "@exav/viewer, a file viewer for the browser: PDF, images, DWG and DXF, Office documents, IFC, STEP, STL, OBJ, PLY, glTF and 3MF models, DICOM, electronic invoices, media and archives, each engine loaded on first use, every asset from the host's own origin."
---

**A file viewer for the browser, as one npm package, `@exav/viewer`.** It
shows <!-- formats:viewer-summary -->PDF, images, DWG and DXF drawings, Word, Excel, PowerPoint and CSV, text (Markdown, JSON, XML, source code), IFC, STEP, STL, OBJ, PLY, glTF and 3MF models, DICOM, electronic invoices (UBL, CII, FatturaPA), video, audio, and what is inside an archive<!-- /formats:viewer-summary -->. It also reads, by
converting them in the browser, the 1997 Office formats, RTF, OpenDocument,
Numbers, Keynote and Visio files. Each format is a plugin; a host lists the
ones it opens, and only their engines are bundled. An engine's code is
fetched when the first file of its format opens, never before.

**[Try the demo](/viewer/demo/)**: its samples are public-domain, CC0,
CC-BY, MIT, BSD or Apache files, most of them made for the demo
([exav-samples](https://github.com/sylvinus/exav-samples) and the
[example files](/viewer/examples/), with each author and licence), and a
file you open in it stays in your browser.

- **A hostile file reaches nothing.** In the sandboxed mode each file opens
  in an `<iframe sandbox="allow-scripts">` of its own, in an opaque origin,
  under a policy that lets nothing in, and, when the host page's own policy
  has `frame-src` and `child-src` naming the frame's origin alone, nothing
  out: an engine a file manages to run code in finds no cookie, no storage,
  no page to read and no way to send anything. The host checks every message
  the frame sends.
  [Security](/viewer/security/) gives the guarantees, per
  browser, and the checks that keep them.
- **exav's own decoders in WebAssembly.** The image formats browsers do not
  draw (TIFF in most of them, BMP variants, ICO, PNM, QOI, DDS, farbfeld,
  HDR, JPEG 2000, JBIG2, JPEG XL, camera RAW files shown by their embedded
  preview or developed from their sensor data), the JPEG 2000, JBIG2 and fax images inside PDFs,
  PDF pages, DWG and DXF drawings, Word, Excel and PowerPoint documents, DICOM
  files, electronic invoices, and IFC, STEP, STL, OBJ, PLY, glTF and 3MF models
  are decoded by [exav-render](/subprojects/exav-render/), safe Rust compiled to
  wasm and run in a worker. So are the converters of the formats the Office
  engine does not read: spreadsheets (XLS, ODS, Numbers) to XLSX, presentations and
  drawings (PPT, ODP, Keynote, ODG, Visio) to PPTX, and text documents (DOC,
  ODT, RTF, Pages) to DOCX. The modules import nothing but wasm-bindgen's plumbing:
  no network, no global object, and no clock but the one the PDF module times
  its pages with. A crafted file can fail to open,
  or be stopped after a time limit or at its module's memory cap; what the
  decoder does stays in its worker.
- **One origin.** Workers, wasm, fonts, CMaps:
  every file an engine fetches is served by the host. The
  viewer runs under a strict [Content-Security-Policy](/viewer/integration/#content-security-policy),
  offline, and sends nothing to a third party.
- **Archives open in place**, with the same plugins: a PDF inside a zip has
  its outline, a zip inside a zip opens too, and the extraction is bounded
  by [exav-unpack](/unpack/wasm/)'s limits.
- **Framework-free core, React UI on top.** The core mounts a file into an
  element and hands back stores to follow (pages, zoom, layers, the
  archive's members...). `@exav/viewer/react` draws the default chrome from
  them; any piece of it can be restyled with CSS custom properties or
  replaced.

## Formats

| Format | Plugin | Engine | Install beside the package |
|---|---|---|---|
| PDF | `pdf()`, `@exav/viewer/pdf` | the package's own module, in a worker | nothing |
| PNG, JPEG, GIF, WebP, AVIF, SVG | `image()`, `@exav/viewer/image` | the browser | |
| TIFF, BMP, ICO, PNM, QOI, DDS, farbfeld, HDR, JPEG 2000 (.jp2, .jpf, .j2k), JBIG2 (.jb2), JPEG XL (.jxl) | `image({ wasmDecoders: true })` | exav-render, in a worker: a TIFF, BMP, JPEG 2000 or JPEG XL with a colour profile is shown converted to sRGB | |
| Camera RAW: DNG, CR2, CR3, CRW, NEF, NRW, ARW, SR2, SRF, ORF, RW2, RAW, RWL, RAF, PEF, SRW, 3FR, IIQ, X3F, MRW, DCR, KDC, ERF, MEF, MOS | `image({ wasmDecoders: true })` | exav-render, in a worker: the largest JPEG or RGB preview the file embeds, turned by its Exif orientation; when that preview is a thumbnail (under 1,024 pixels) or missing, the picture is developed from the sensor data at half size (DNG, CR2, MRW, ORF, NEF and other uncompressed TIFF/EP files, RAF of uncompressed X-Trans samples), a DNG with the exposure, profile tone curve and opcode lists it states, a picture whose file states no tone curve with a standard contrast curve, and a file whose layout is not read shows an error | |
| DWG (every AutoCAD release from 2.1 to 2027; those since 2018 share one file format), DXF | `dwg()`, `dxf()`, `@exav/viewer/cad` | exav-render, in a worker; WebGL2 | |
| Word, Excel, PowerPoint | `docx()`, `xlsx()`, `pptx()`, `@exav/viewer/office` | [exav's Office engine](#office-documents), in a worker; the ZIP's central directory (where it ends, how large a deck or a document is) read first by exav-unpack's ZIP reader (`exav_viewer_sniff`) | |
| CSV, TSV | `csv()` | the separator and encoding read off the bytes, then drawn as a workbook | |
| XLS (.xls, .xlt; Excel 2.1 to 2003); ODS (.ods, .ots, .fods); Numbers (.numbers); an XML Spreadsheet 2003, HTML table or SYLK file saved as .xls | `xls()`, `ods()`, `numbers()`, `@exav/viewer/office`, with `xlsx()` | exav-render's `sheets`, in a worker: converted to XLSX, shown by `xlsx()` | |
| PPT (.ppt, .pps, .pot; PowerPoint 95 and 97 to 2003); ODP (.odp, .otp, .fodp); Keynote (.key, every version); ODG (.odg, .otg, .fodg); Visio 2013 and later (.vsdx, .vsdm, .vstx, .vstm) | `ppt()`, `odp()`, `keynote()`, `odg()`, `visio()`, `@exav/viewer/office`, with `pptx()` | exav-render's `slides`, in a worker: converted to PPTX, shown by `pptx()`; a page of a drawing is a slide | |
| RTF (.rtf); DOC (.doc, .dot; Word 6 to 2003); ODT (.odt, .ott, .fodt); Pages (.pages; Pages 5 and later) | `rtf()`, `doc()`, `odt()`, `pages()`, `@exav/viewer/office`, with `docx()` | exav-render's `docs` (a prototype), in a worker: converted to DOCX, shown by `docx()` | |
| What none of those converters reads: binary Visio (.vsd, .vst), Visio 2003 XML (.vdx, .vtx), CorelDRAW (.cdr, .cmx), Publisher (.pub), PageMaker (6 to 7), FreeHand (3 to 11), QuarkXPress (3.1 to 4.1), Zoner Draw (4, 5), WordPerfect Graphics (.wpg); a CSV or DIF saved as .xls | `visio()`, `coreldraw()`, `publisher()`, `pagemaker()`, `freehand()`, `quarkxpress()`, `zonerdraw()`, `wpg()`, `@exav/viewer/office`, with `pdf()` and `xlsx()` | an [external converter](/viewer/integration/#the-external-converter) the host names; without one the file ends in the `needs_converter` error | the converter's package |
| Text: .txt, .text, .log; Markdown (.md, .markdown); JSON (.json, .geojson); XML (.xml, .xsd, .xsl, .xslt, .rss, .atom, .kml, .gpx, .rdf, .wsdl, .plist); HTML as source (.html, .htm, .xhtml); YAML, TOML, INI and conf files, .jsonl, .srt and .vtt subtitles, diffs (.diff, .patch); source code and scripts (.js, .ts, .py, .sh, .css, .c, .h, .rs, .go, .java and the like) | `text()`, `@exav/viewer/text` | written for the viewer, in TypeScript, with a small wasm module | |
| IFC (IFC2X3, IFC4, IFC4X3) | `ifc()`, `@exav/viewer/ifc` | exav-render, in a worker; drawn with three.js | `three` |
| STEP (.stp, .step, gzipped .stpz; AP203, AP214, AP242) | `step()`, `@exav/viewer/step` | exav-render, in a worker; drawn with three.js. Solids and surface models, placed as the assembly places them, in the file's colours and units, the parts listed by their path in the assembly. Tessellated shapes (AP242) are drawn unless they repeat an exact one that is shown. Dimensions, tolerances and notes, and wireframes are not drawn, and a warning says so | `three` |
| [DICOM](#dicom) (.dcm, .dicom, and files named anything): told by their bytes | `dicom()`, `@exav/viewer/dicom` | exav-render, in a worker: frames with window and level, the data elements, an encapsulated PDF. Not for diagnosis | |
| STL (binary, ASCII) | `stl()`, `@exav/viewer/model` | exav-render, in a worker; drawn with three.js | `three` |
| [Electronic invoices](#electronic-invoices): UBL 2 invoices and credit notes (self-billed and freight invoices too), Cross Industry Invoices (XRechnung, Factur-X XML), ZUGFeRD 1.0, FatturaPA; told by the root element and its namespace | `invoice()`, `@exav/viewer/invoice` | exav-render, in a worker: a page of the file's own values, the XML one click away | |
| 3MF (.3mf; also a ZIP holding a `3D/3dmodel.model` part) | `threemf()`, `@exav/viewer/model` | exav-render, in a worker and a WebAssembly module of its own that only a 3MF loads, its parts read by exav-unpack's ZIP reader; drawn with three.js. Build items, components, transforms, base materials, colour groups, textures (parts of the package), the file's unit, and objects in other model parts as slicers write them; slices, beam lattices and support objects are counted, not drawn | `three` |
| Wavefront OBJ (.obj), Stanford PLY (.ply, ASCII and binary), glTF 2.0 (.gltf with `data:` buffers or buffer files among the files given with it, .glb) | `obj()`, `ply()`, `gltf()`, `@exav/viewer/model` | exav-render, in a worker; drawn with three.js. Geometry, groups and nodes, vertex and material colours; a glTF's materials are drawn as the file says (one draw each: base colour, emissive, normal, occlusion and metallic-roughness maps in PNG, JPEG and WebP, their texture coordinates and `KHR_texture_transform`, metallic and roughness factors, specular and glossiness materials, index of refraction, specular and clearcoat, opaque, masked and blended alpha, `KHR_materials_unlit`, `doubleSided`; KTX2 textures, sheen, iridescence, anisotropy and transmission are not drawn, and are named in a warning), and an OBJ's materials (its `.mtl` files and their images among the files given with it: `Kd`, `map_Kd` on the `vt` coordinates, `d`), held to `maxTextureBytes`, `maxTextureSize` and `maxTextures`; no textures of other formats or animations, and no file or URL named by the model is fetched, only files of the [tree](/viewer/api/#the-files-around-a-file) the viewer is given (a glTF whose buffers are other files that are not there shows the error; an OBJ whose library or image is not there is drawn without it, with a warning). A PLY without faces is a point cloud, drawn as unlit squares that face the camera, in the file's colours, framed and moved as a mesh is (each square is two triangles, not a GL point: GPUs differ on the largest point they draw and on whether they draw a point whose centre is outside the view, which left seams in pictures drawn in tiles); the points count against `maxPoints`, and it has a size and a count of points but no figures | `three` |
| Video, audio (MP4, MOV, WebM, Ogg; MP3, M4A, AAC, WAV, Ogg, Opus, FLAC) | `video()`, `audio()`, `@exav/viewer/media` | the browser, with its controls or the host's | |
| Archives: zip, 7z, rar, tar, cab, lzh, arj, ar and deb, rpm, cpio, xar and pkg, zoo, arc, alz, egg; compressed files: gz, bz2, xz, lzma, zst, lz4, lz, Z; packages that are zips (jar, war, apk, aab, ipa, xpi, whl, nupkg, vsix, kmz, msix); comic books (cbz, cbr, cb7, cbt); disc and disk images: iso, dmg, wim, vhd, vhdx, vmdk, qcow2, partitioned img; chm help files; `winmail.dat` | `archive()`, `@exav/viewer/archive` | [exav-unpack](/unpack/wasm/) in wasm | `@exav/unpack-wasm` |

The peer ranges, the versions the package is built with and what each adds
to a build are in a [table](/viewer/integration/#peer-dependencies). All are
optional.

`@exav/viewer/all` exports `allPlugins()`, every plugin at once, the
converted formats included, for a host that installs every engine. Its
`conversion` option takes what `rtf()`, `doc()` and the other converted
formats take, and each converter is downloaded only when a file needs it.

## Browsers

Safari 16.4, Chrome or Edge 109, Firefox 115, or later. In an older browser
some files may open and others not; PDFs need WebAssembly SIMD, which these
versions have.

## Electronic invoices

An XML file whose root element is an invoice's opens as a readable page:
seller, buyer, numbers, dates, lines, taxes, totals, payment, notes and the
files packed in it, each of which can be opened, or saved (`invoice({ save:
false })` leaves only Open). A FatturaPA file of several
invoices shows each. The page is laid out as a paper invoice, with the amount
due (or else a total the file writes) at the top; format and transmission
identifiers are under "More details". Every amount, date and identifier is the file's own
text: nothing is computed or rounded, and whether the totals add up is not
checked. A code is shown as written, with its name where the viewer has one.
An invoice in a signed envelope (`.p7m`) opens the same way, and the page says
that the signature was not checked.
Elements that hold text and are not on the page are counted and named, and
"Show the XML" opens the source. FatturaPA's simplified form, and any other
XML, opens as XML. Nothing the file links to is fetched. A file past
`maxBytes` (32 MiB) is shown as XML.

## DICOM

A DICOM file (PS3.10, with its preamble, with a file meta group alone, or a
bare data set that names its SOP class) opens with its picture, its data
elements and a line saying that the viewer is **not for diagnosis**: it is not
a medical device, and nothing about it has been checked for clinical use.

- **Pictures**: uncompressed (implicit and explicit VR, both byte orders,
  deflated), RLE, deflated frames, JPEG baseline and 8-bit extended, lossless
  JPEG and JPEG 2000. Grey of 1 to 32 bits, signed or not, and floating point, with the
  rescale, the file's window, VOI LUT and MONOCHROME1; RGB and YBR of 8 to
  32 bits, and palette colour, segmented or not.
- **Window and level**: the file's to start with (without one, the frame's
  own range), changed by dragging the picture or by typing.
- **Frames** of a multi-frame file, with a slider.
- **Data elements**: those that say how the picture is stored are shown; all
  others, which can identify the patient, are folded.
- **Encapsulated documents**: a PDF opens as a PDF, if the `pdf()` plugin is
  there.

Not read, and the page names what it is: JPEG-LS, 12-bit lossy JPEG, HTJ2K
and MPEG. Overlays are not drawn, and the page says so. Colour profiles are
not applied.

## Office documents

Word, Excel and PowerPoint files (DOCX, XLSX, PPTX) are drawn by exav's own
Office engine, safe Rust in a worker, the same code `exav-render` and the
daemon's thumbnails draw with: a changed, render-only copy of
[BetterOffice](https://github.com/openooxml/betteroffice) (Apache-2.0). No
office library is installed beside the package.

- **Word and PowerPoint** have what the PDF view has: text selection and copy,
  find, highlights, links, pictures and printing, and for Word zoom, pan and
  pinch (a slide is always fitted to the view). A long Word document
  shows its first pages before the rest is laid out, and tracked changes are
  marked: insertions underlined, deletions struck through.
- **Comments of a Word document** are hidden, so that a page shows as it prints.
  When there are some, a button lists them in the side panel and marks the text
  they are about; one opens in a box with its replies, and a resolved one
  says so in the list and in the box. One in a header or a footer is listed
  without a place.
  Comments of DOC and OpenDocument files are shown too, those of RTF files are
  not.
- **Slides** show one at a time, and a panel lists them. Speaker notes unfold
  below, and Present shows the slides alone in full screen: a click, Space, the
  arrows or a swipe turn them, Esc ends it. Animations and transitions are not
  played, and links are not followed while presenting.
- **Spreadsheets** are a scrolling grid: frozen panes, sheet tabs with their
  colours, zoom, find in the cells, links, a column that can be dragged wider,
  cell comments, colour scales, data bars and icon sets. A file opens on the
  sheet it was saved on; a hidden sheet is said to be hidden. A bar above the
  sheet gives the selected cell's address and its formula or whole value.
  Formulas show the results the file holds: nothing is calculated.
- **Printing a spreadsheet** prints the sheet shown, on the pages its own
  settings make: print area, repeated titles, paper, orientation, scale, breaks,
  headers and footers. Pictures in a header and printed cell comments are left
  out.
- **Fonts** the file does not hold come from the package (Arimo, Tinos,
  Cousine) and from the [font packages](/viewer/api/#fonts-a-pdf-does-not-hold)
  the host serves: `@exav/fonts` has Exav Sans C (Carlito renamed) and Caladea,
  which have the widths of Calibri and Cambria, and other scripts, symbols,
  mathematics and emoji (in one colour); `@exav/fonts-cjk` has Chinese, Japanese
  and Korean.
  The same files draw on the server, so lines break alike there. A character
  none of them has is drawn with the device's own font, letter by letter:
  without these packages, Chinese and Japanese read well, and scripts whose
  letters join, such as Arabic, do not.

SVG pictures are drawn from the PNG copy that Office stores beside them.

## Converted formats

The Office engine reads Open XML. A file in another Office format is
converted first, in a worker of its own, and the result is drawn as the Open
XML format it became:

- **Spreadsheets** (XLS, ODS, Numbers, and the XML, HTML and SYLK files Excel
  opens from a .xls name) become XLSX, shown as a workbook.
- **Presentations and drawings** (PPT, ODP, Keynote, ODG, Visio 2013 and
  later) become PPTX. A page of a drawing is a slide, in the size of the
  largest page.
- **Text documents** (DOC, ODT, RTF, Pages) become DOCX. This converter is a
  prototype: pages can break differently from the original's.

The converters are [exav-render](/subprojects/exav-render/#office-documents)'s
`sheets`, `slides` and `docs`, compiled to three wasm modules that ship inside
the package (`exav_viewer_sheets`, `exav_viewer_slides`,
`exav_viewer_docs`; their [sizes](/viewer/integration/#two-kinds-of-files)
are on the Integration page). A host installs nothing for them, and nothing is
fetched but the module. Values are shown as the file stored them: nothing is
recalculated and no macro runs.

A DOCX, XLSX or PPTX with a password opens once the user has typed it.

A file a converter recognises and cannot convert (a DOC, XLS or PPT with a
password, too large, damaged, in a version it does not read) ends in the Office error,
and its cause says why. An external converter the host set gets the file
before that, and the error is shown when it fails too.

Binary Visio (.vsd), CorelDRAW, Publisher, PageMaker, FreeHand, QuarkXPress,
Zoner Draw, WordPerfect Graphics, and a CSV or DIF named .xls are read by no
converter of the package. They go to an **external converter**, a module the
host names, and end in the `needs_converter` error when it names none.
[Integration](/viewer/integration/#the-external-converter) gives its contract.
The live demo is built with none.

## Text

The text plugin claims the names and content types in the table and no
other: a file is not opened as text because it happens to be text. `.svg` is
not claimed (it is an image, below), and HTML is shown as
its source, never as a page. It is also what opens the text files inside an
archive, by their names.

- **Nothing is interpreted.** The page is built with `createElement` and
  `textContent`; no markup string from the file is ever parsed, so a
  `<script>`, an `onerror` image or an entity in a file is text on the page.
  JSON and XML are reindented by a tokenizer, not parsed to a tree: JSON
  numbers keep their text (12345678901234567890 and 1.10 stay as written),
  and an XML entity or DTD is neither expanded nor fetched.
- **Markdown** is CommonMark with tables and strikethrough, read in
  WebAssembly (pulldown-cmark, in exav-render) into a tree of data that the
  page draws element by element: headings, emphasis, strong, strike, code spans
  and fences, quotes, nested lists, tables, rules, links, entities, reference
  links and hard breaks. Raw HTML is shown as text, and an image is its alt
  text in brackets: nothing is loaded. A
  link to an absolute `http:`, `https:` or `mailto:` address (without
  credentials) is drawn as its label with the address written beside it, and
  opens on a click or Enter as a PDF's links do: in the sandboxed frame the
  host asks first (`confirmLink`), in the page it opens a new tab with no
  opener, or the mail program for a `mailto:` one. Any other target
  (`javascript:`, `data:`, `file:`, a relative path) leaves the label alone.
  A link is not an anchor, so the document itself never navigates.
- **What the bytes say.** A byte-order mark picks UTF-8 or UTF-16;
  otherwise UTF-8 if the bytes are valid in it, else windows-1252. A file
  with a NUL byte in its first 64 KiB, or mostly control characters, is
  not text, and the viewer says so instead of drawing noise. Control
  characters show as their Control Pictures glyph, and the bidirectional
  marks, embeddings, overrides and isolates (CVE-2021-42574) and the line and
  paragraph separators show as `<U+202E>` and the like, so a file cannot
  reorder or hide what it says. They are the characters the scanner and the
  extractor hide in a name.
- **Limits.** The first 2 MiB and 50,000 lines are read, a line is cut at
  10,000 characters, a Markdown document is cut at 100,000 nodes and
  nests quotes and lists ten deep, JSON nests a hundred deep. A warning
  (`text_truncated`, `text_long_lines`) says when anything was left out.
  Text is drawn in blocks of 200 lines, the rest after the first paint, so
  that a large file does not freeze the tab. A URL source is downloaded
  whole before it is cut.

STEP files are read by exav's own engine, which shares IFC's reader of the
format and its meshing of faces: planes, cylinders, cones, spheres, tori,
B-splines, extrusions and revolutions. A shape the engine cannot mesh is left
out and counted in a warning. Curved faces are cut into flat triangles, so
the model is for looking at, not for measuring. An assembly may place one
part many times: `maxTriangles` and `maxParts` bound what is drawn.

IFC models are read and meshed by exav's own engine, written from
buildingSMART's schemas and documentation: placements, mapped items,
extrusions of every profile type, revolutions, sweeps along a curve,
tessellated face sets, faceted B-reps, advanced B-reps (planar, cylindrical,
spherical, toroidal and B-spline faces, the last cut by their bounds),
surface models, CSG primitives, booleans with half-spaces, and openings cut
out of their walls. Categories can be hidden, and so can the building
storeys of a model that has two or more (the `storeys` controller, listed
above the categories). An element the file gives no colour is drawn in its
class's (walls and slabs neutral, glass blue and see-through, doors brown;
grey for a class the table does not list). A model is framed on
its elements, less any standing apart from all the others (an object an
export left a kilometre away, a geo-referencing marker), which are still
drawn; the wheel zooms towards the pointer.

A PDF's pages are drawn by exav's engine, those near the screen only. Over each
lies its text, transparent, to select and copy, and its links: to a place
in the document, which scrolls there, to an `http:` or `https:` address,
opened in a new tab, or to a `mailto:` one, opened in the mail program (both
after the host's question in the sandboxed frame).
The browser's find in page sees the text of the pages near the screen
only. Other annotations are drawn as they look, and a document's
JavaScript never runs. A Word document's pages and a presentation's slides
carry their text and hyperlinks the same way, and copy with a line break
between paragraphs. In a spreadsheet, the cells selected (click, drag, or
the row and column headers, with Shift to extend, or Ctrl+A or ⌘A for all)
copy with Ctrl+C or ⌘C as tab-separated rows, which paste into another
spreadsheet as cells. A selection of more than 100,000 cells is not copied,
and the bar above the sheet says so.

An SVG is a document that can carry script, so it is drawn as an
`<img>`, where the browser runs none of it and fetches nothing it names,
and drawn again sharp when zoomed.

## Install

```bash
npm install @exav/viewer
# then the engines of the formats you open, for instance:
npm install three react react-dom
```

With Vite, add the plugin. It copies the engines' runtime files into the
build, under `exav-viewer/`, and serves them in development:

```ts
// vite.config.ts
import { exavViewer } from "@exav/viewer/vite";

export default { plugins: [exavViewer()] };
```

Other bundlers: [Integration](/viewer/integration/).

## A first viewer

```tsx
import { useState } from "react";
import "@exav/viewer/styles.css";
import { dwg, dxf } from "@exav/viewer/cad";
import { image } from "@exav/viewer/image";
import { pdf } from "@exav/viewer/pdf";
import { ViewerDialog, ViewerProvider, type ViewerDialogItem } from "@exav/viewer/react";

// Created once: a new list starts a new viewer.
const plugins = [pdf(), image({ wasmDecoders: true }), dwg(), dxf()];

const items: ViewerDialogItem[] = [
  { id: "plan", name: "plan.dwg", title: "Floor plan", source: { url: "/files/plan.dwg" } },
  { id: "report", name: "report.pdf", title: "Report", source: { url: "/files/report.pdf" } },
];

export function Files() {
  const [index, setIndex] = useState<number | null>(null);
  return (
    <ViewerProvider plugins={plugins} locale="en">
      {items.map((item, i) => (
        <button key={item.id} onClick={() => setIndex(i)}>{item.title}</button>
      ))}
      <ViewerDialog items={items} index={index} onIndexChange={setIndex} />
    </ViewerProvider>
  );
}
```

`ViewerBody` is the same viewer without the dialog, filling its parent.
[React UI](/viewer/react/) covers both, theming and
translations; [Core API](/viewer/api/) covers the viewer
without React and writing a plugin.

The same, with each file in a sandboxed frame: the host serves the frame app
the package ships ([Integration](/viewer/integration/#the-sandboxed-frame)),
and gives `sandbox` to the provider from `@exav/viewer/react/sandbox`, in place
of `plugins`. The engines are then the frame's: no peer dependency to install,
and a host that runs its engines in the page does not carry the frame's code.

```tsx
import { SandboxedViewerProvider } from "@exav/viewer/react/sandbox";

<SandboxedViewerProvider sandbox={{ url: "/exav-frame/index.html" }} locale="en">
```

## In this section

- [Integration](/viewer/integration/): the assets and
  where they are served from, bundlers other than Vite, the external
  converter, caching and offline use, the Content-Security-Policy.
- [React UI](/viewer/react/): components, overrides,
  CSS custom properties, messages.
- [Core API](/viewer/api/): files and sources, sessions
  and controllers, detection, plugins.
- [Security](/viewer/security/): the threat model, the
  sandboxed frame and the in-page mode, the headers to serve, the checks,
  what remains.
- [Example files](/viewer/examples/): the files of the [demo](/viewer/demo/),
  one or more for each format, with their authors, sources and licences.
- [File formats](/formats/): every format, with what the scanner, the
  extractor and the viewer do with it, and an example in the demo.

The Rust decoders behind the wasm modules, and what they do not draw
faithfully yet, are documented under [exav-render](/subprojects/exav-render/).

## Where it lives

`crates/exav-viewer` in the repository: the Rust crate compiled to the
wasm modules (`src/`), the TypeScript sources of the package (`ts/`, the
sandboxed frame's in `ts/frame/`), the demo (`demo/`) and its browser tests
(`e2e/`). The tests run against the demo built for production, as a host
would bundle the package, each file in the frame and in the page, under
their Content-Security-Policies.

## License

MIT. The DWG module contains the NewStroke stroke font, CC0-1.0, and
encoding_rs, whose WHATWG data is BSD-3-Clause; the bundled fonts (Arimo,
Cousine, Tinos) are under the SIL Open Font License. The Office modules hold
a changed copy of BetterOffice, under Apache-2.0. The
package's `NOTICE` lists the rest. The engines installed beside it keep
their own licenses (MIT). An external
converter a host installs keeps its own.
The sandboxed frame app bundles those engines, with their license files in
its `licenses/`.
