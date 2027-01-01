# @exav/viewer

A file viewer for the browser: <!-- formats:viewer-summary -->PDF, images, DWG and DXF drawings, Word, Excel, PowerPoint and CSV, text (Markdown, JSON, XML, source code), IFC, STEP, STL, OBJ, PLY, glTF and 3MF models, DICOM, electronic invoices (UBL, CII, FatturaPA), video, audio, and what is inside an archive<!-- /formats:viewer-summary -->; and, converted in the browser, RTF, the 1997 Office
formats and OpenDocument. One package; each format's engine is
loaded only when a file of that format is opened, and only the engines a
host lists are ever bundled.

**[Live demo](https://exav.org/viewer/demo/)** · **[Documentation](https://exav.org/viewer/)**

- A hostile file reaches nothing of the host: in the sandboxed mode each
  file opens in an `<iframe sandbox="allow-scripts">` of its own, in an
  opaque origin, under a policy that lets nothing in, and the host
  checks every message the frame sends. Nothing goes out either when the
  host page's own Content-Security-Policy has `frame-src` and `child-src`
  naming the frame's origin and nothing else. See
  [Security](https://exav.org/viewer/security/).
- Formats browsers do not draw (TIFF, BMP variants, ICO, PNM, QOI, DDS,
  farbfeld, HDR, JPEG 2000, JBIG2, JPEG XL, camera RAW files, shown by the
  preview they embed or developed from their sensor data), DWG/DXF drawings and IFC, STEP, STL, OBJ, PLY, glTF and 3MF
  models are decoded by exav's own Rust decoders, compiled to WebAssembly and run in workers. So are
  PDF pages. The modules import nothing but wasm-bindgen's plumbing: no network, no global
  object, and no clock but the one the PDF module times its pages with.
- Nothing is fetched from another origin. Every asset (workers, wasm, fonts,
  CMaps) is served by the host, so the viewer runs under a strict
  Content-Security-Policy and offline.
- Archives open in place, an archive inside an archive included, with the
  same plugins.
- What a file is comes from its first bytes (a Blob, bytes, a file read by
  ranges, every member of an archive, and an address the viewer can fetch), by
  the detection exav's scanner uses, compiled to WebAssembly: a PDF named
  `.png` opens as a PDF, and a ZIP named `.txt` as an archive, in the page
  and in the sandboxed frame. A file whose first bytes cannot be read is told
  by its name and type, and by its engine when that finds the bytes are
  another format (an image that is a PDF).
- Whatever draws something can be exported as a picture: a page, a region of
  it in the format's own coordinates (a fraction of a page, pixels of an
  image, drawing units, a 3D camera), or what the user sees now
  (`controllers.viewport`), drawn again from the document's data at the size
  asked for, as an `ImageBitmap` or an image file (`pictures.raster`,
  `pictures.toBlob`), in the sandboxed frame too. See
  [Pictures of pages](https://exav.org/viewer/api/#pictures-of-pages).
- A session keeps its zoom and place when the same document comes again with
  other bytes (`session.replace`), in the sandboxed frame too.
- A framework-free core with a plugin contract, and a default React UI on
  top of it whose every piece can be restyled or replaced.

## Install

```bash
npm install @exav/viewer
```

then the engines of the formats you open (all optional peer dependencies):

| Format | Plugin | Install beside it |
|---|---|---|
| PDF | `pdf()` from `@exav/viewer/pdf` | nothing: the package's own wasm module draws the pages |
| Images, SVG, camera RAW (DNG, CR2, CR3, NEF, ARW, ORF, RW2, RAF, PEF, SRW, 3FR, IIQ, X3F and more: the largest embedded preview, or the sensor data developed at half size when the preview is a thumbnail) | `image({ wasmDecoders: true })` from `@exav/viewer/image` | nothing |
| DWG, DXF | `dwg()`, `dxf()` from `@exav/viewer/cad` | nothing |
| Word, Excel, PowerPoint, CSV | `docx()`, `xlsx()`, `pptx()`, `csv()` from `@exav/viewer/office` | nothing: exav's own Office engine draws the pages in a wasm module of the package (a CSV or TSV is read into an XLSX first) |
| RTF, DOC, ODT, Pages | `rtf()`, `doc()`, `odt()`, `pages()` from `@exav/viewer/office`, beside `docx()` | nothing (converted by exav-render's `docs`, a prototype; an external converter and `pdf()` do better) |
| XLS, ODS, Numbers | `xls()`, `ods()`, `numbers()` from `@exav/viewer/office`, beside `xlsx()` | nothing (an external converter for the files exav-render's `sheets` does not recognise) |
| PPT, ODP, Keynote, ODG, Visio (VSDX) | `ppt()`, `odp()`, `keynote()`, `odg()`, `visio()` from `@exav/viewer/office`, beside `pptx()` | nothing (an external converter and `pdf()` for the files exav-render's `slides` does not recognise, such as the binary .vsd) |
| Binary Visio (VSD), CorelDRAW, Publisher, PageMaker, FreeHand, QuarkXPress, Zoner Draw, WPG | `visio()`, `coreldraw()`, `publisher()`, `pagemaker()`, `freehand()`, `quarkxpress()`, `zonerdraw()`, `wpg()` from `@exav/viewer/office`, beside `pdf()` | an external converter (see below) |
| Text, Markdown, JSON, XML, source code | `text()` from `@exav/viewer/text` | nothing (a small wasm module, loaded when a text file is opened, says with the scanner's rule how it is read, and reads Markdown, JSON, XML and diffs) |
| IFC | `ifc()` from `@exav/viewer/ifc` | `three` |
| STEP (.stp, .step, .stpz) | `step()` from `@exav/viewer/step` | `three` |
| STL, OBJ, PLY, glTF, 3MF | `stl()`, `obj()`, `ply()`, `gltf()`, `threemf()` from `@exav/viewer/model` | `three` |
| DICOM (not for diagnosis) | `dicom()` from `@exav/viewer/dicom` | nothing |
| Electronic invoices: UBL, CII, ZUGFeRD 1.0, FatturaPA | `invoice()` from `@exav/viewer/invoice` | nothing |
| Video, audio | `video()`, `audio()` from `@exav/viewer/media` | nothing |
| Archives | `archive()` from `@exav/viewer/archive` | `@exav/unpack-wasm` |
| Default UI | `@exav/viewer/react` | `react`, `react-dom` (19) |

The viewer needs Safari 16.4, Chrome or Edge 109, Firefox 115 or later.

What each format costs to load, wasm modules and frame included, in bytes
(raw, brotli and gzip), is on the
[Integration](https://exav.org/viewer/integration/#two-kinds-of-files) page.

A PDF whose fonts are not in the file is
drawn with the package's Latin, Greek, Cyrillic and Hebrew fonts, and with the
packages you serve (`fonts: { url }`, one address or a list): `@exav/fonts`
(0.1, about 3 MB) for Calibri, Cambria, other scripts, symbols, mathematics and
emoji, and `@exav/fonts-cjk` (0.1, about 41 MB) for Chinese, Japanese and Korean;
a character none of these has is drawn with the device's own font, and is an
empty box where the device has none either. See
[Fonts a PDF does not hold](https://exav.org/viewer/api/#fonts-a-pdf-does-not-hold).

An encrypted PDF, DOCX, XLSX or PPTX asks for its password. A PDF that numbers
its pages itself shows them in a page box. The side panel has a find box.

#### Office documents

Word, Excel and PowerPoint files are drawn by exav's own engine, in a worker,
the same code that draws them in `exav-render`. Word pages and slides have the
PDF view's zoom, pan, pinch, text selection, find, links, pictures and
printing; slides show one at a time, and a long Word document shows its first
pages before the rest is laid out. A workbook is a scrolling grid with frozen
panes, sheet tabs, zoom, find, a column that can be dragged wider, cell
comments, and a selection that copies as tab-separated rows.

Fonts a file does not hold come from the package and, for Calibri, Cambria and
other scripts, from the `@exav/fonts` and `@exav/fonts-cjk` packages you serve,
with the same `fonts` option as `pdf()`.

IFC models (IFC2X3, IFC4, IFC4X3) are read and meshed by exav's own engine
(exav-render), and three.js draws them. Categories and building storeys
(`controllers.storeys`, for a model with two or more) can be hidden.

STEP files (AP203, AP214, AP242) are read by the same engine: solids and
surface models, placed as the assembly places them, in the file's colours and
units. Tessellated shapes (AP242) are drawn unless they repeat an exact one
that is shown. Dimensions, tolerances and notes, and wireframes are not drawn,
and a warning says so.

DICOM files open with their frames (window and level by dragging), their data
elements, those that can identify the patient folded, and an encapsulated PDF
as a PDF. **Not for diagnosis.** A compression or pixel layout that is not
read is named.

Electronic invoices (XML in the UBL, Cross Industry Invoice, ZUGFeRD 1.0 or
FatturaPA syntax) open as a page of the file's own values, with the XML one click away.
Nothing is computed, and elements the page does not show are counted.

XLS, ODS and Numbers are converted to XLSX, shown by `xlsx()` as a
workbook; PPT, ODP, Keynote, ODG and VSDX (a page to a slide) to PPTX, shown
by `pptx()`; RTF, DOC, ODT and Pages to DOCX, shown by `docx()`. All by exav-render,
which the package ships as WebAssembly modules
(`wasm/exav_viewer_sheets_bg.wasm`, `..._slides_...`, `..._docs_...`): no
install is needed, and nothing is fetched besides the module. What no
converter of the package reads (binary Visio, CorelDRAW, Publisher,
PageMaker, FreeHand, QuarkXPress, Zoner Draw and WordPerfect Graphics
files, a CSV or a DIF saved as .xls) goes to an external converter if the
host set one, and ends in the "needs_converter" error, with the format's
name, if not. Each plugin also takes its templates (.dot, .pps, .pot, .xlt,
.ott, .otp, .ots, .otg, Visio's), the flat XML OpenDocument files (.fodt,
.fodp, .fods, .fodg), and Word 6.0/95 and Excel 2.1 to 95 files. What the
bytes are decides, within each kind: an RTF saved as .doc is read as RTF,
an XLSX named .xls is shown unconverted. The sandboxed viewer opens these
formats only when named in `formats` (`BUILTIN_ORDER` names every one).

A file a converter of the package recognises and cannot convert (encrypted
with a password, too large, damaged, of a version it does not read) goes to
the external converter when the host set one; without one, or when that one
fails too, it ends in the Office error, whose cause is a `SheetConversionError`,
`SlideConversionError` or `DocConversionError` naming the reason in its
`kind`. exav-render reads PowerPoint 95
and 97 to 2003 (2 to 4 are recognised and reported as unsupported), Excel 2
to 2003, the text formats Excel opens from a .xls file (XML Spreadsheet
2003, HTML tables, SYLK), OpenDocument drawings (a page to a slide, in the
largest page's size) and Keynote and Numbers of every version. Text
documents (DOC, ODT, RTF, Pages) are read by `docs`, a prototype, where no
external converter is set; with one, text documents go to it. `docs` reads
Pages 5 (2013) and later and reports Pages '09 as unsupported.

### The external converter

`rtf({ externalConverter })` and the other plugins take `converter` and
`externalConverter` (a plugin's options, or `conversion` in the sandboxed
viewer's):

- `converter`: which goes first, `"exav"` (the package's converters) or
  `"external"`, for every format or per format (`{ doc: "exav" }`). A file the
  first cannot read goes on to the other when both are there. By default the
  package's go first, except for text documents, where the external converter
  does when there is one.
- `externalConverter`: where the converter is. A URL (absolute, rooted, or
  relative to the page) of an ES module, or the name of a package copied
  beside the viewer's assets, which `exavViewer({ externalConverter:
  "<package>" })` of `@exav/viewer/vite` (or `exav-viewer-assets
  --external-converter <package>`) copies: its published files go under
  `assetBase`, and `manifest.json` names its entry. Default: none.

The module exports `convert`, and may export `prefetch`:

```ts
export function convert(bytes: Uint8Array, options: {
  hint: string;          // what the viewer took the file for: "rtf", "doc", "odt", "pages",
                         // "ppt", "odp", "keynote", "xls", "ods", "numbers", "odg", "visio",
                         // "coreldraw", "publisher", "pagemaker", "freehand", "quarkxpress",
                         // "zonerdraw" or "wpg": a hint, the bytes decide
  maxMemory?: number;    // bytes, when the host set the `maxMemory` option
  signal?: AbortSignal;  // aborted when the file is closed or `timeoutMs` passes: reject
  onProgress?: (p: ConvertProgress) => void;
}): Promise<{ format: "pdf" | "xlsx"; bytes: Uint8Array }>;

export function prefetch?(hint: string): string[] | Promise<string[]>;  // URLs, relative to the module
```

`ConvertProgress` is `{ stage: "download"; loaded; total }` (the module's
code and data arriving, `total` 0 when not known), `{ stage: "start" }`, and
`{ stage: "load" | "export"; done; total }`; the viewer shows them as its
loading and converting steps. A PDF is shown by `pdf()`, an XLSX by
`xlsx()`: register them. A rejection ends in the Office error, its cause an
`ExternalConversionError` (`kind` "failed", with the module's error as its
cause, or "timeout": the viewer stops waiting after `timeoutMs` whether or
not the module looks at its signal). `e2e/fixtures/fake-converter.js` is a
minimal module that implements it.

## Use

With Vite, add the plugin, which copies the engines' runtime files into the
build and serves them in development:

```ts
// vite.config.ts
import { exavViewer } from "@exav/viewer/vite";

export default { plugins: [exavViewer()] };
```

```tsx
import "@exav/viewer/styles.css";
import { dwg, dxf } from "@exav/viewer/cad";
import { pdf } from "@exav/viewer/pdf";
import { image } from "@exav/viewer/image";
import { ViewerBody, ViewerProvider } from "@exav/viewer/react";

const plugins = [pdf(), image({ wasmDecoders: true }), dwg(), dxf()];

export function Preview({ file }: { file: File }) {
  return (
    <ViewerProvider plugins={plugins} locale="en">
      <ViewerBody file={{ id: file.name, name: file.name, type: file.type, source: { blob: file } }} />
    </ViewerProvider>
  );
}
```

`ViewerDialog` shows a list of files in a modal with previous and next,
download and "open in a new tab". Left and Right go to the previous and next
file, except while a model or drawing has the focus, where they move its
view; `arrows="dialog"` makes the dialog take them always (the canvases'
`arrowKeys: "vertical"` option does the same from their side, and is the one
a sandboxed frame needs). See
[`ViewerDialog`](https://exav.org/viewer/react/#viewerdialog).

Ctrl+F (Cmd+F on a Mac) with the focus in the viewer opens the find of a file
that has one (PDF, drawings, Word, PowerPoint and spreadsheets);
`findKey={false}` leaves it to the browser. A PDF's comments
(sticky notes, and the text of highlights and other markups) open on its pages
and are listed in the side panel (`controllers.comments`; `comments: false` in
`pdf()` leaves them out). The files inside a PDF are listed there too, to be
opened or saved (`controllers.attachments`; `attachments: false` leaves them
out). A Word file is shown as it prints; when it has comments, a button lists
them in the side panel, says which are resolved, and marks their text
(`comments: false` in `docx()` leaves them out).

The models and drawings leave their input to the host when asked, in the
plugin's options and in `sandbox.options` (`cad`, `ifc`, `model`):
`keyboard: false` takes no key (and no focus), so the host keeps its own `+`,
`-` and `0`; `wheel: "page"` leaves a plain wheel to the page, which scrolls,
and `"pan"` moves the view with it (images take the same `wheel`, in
`image()` and `sandbox.options.image`). A pinch still zooms. See
[Keyboard](https://exav.org/viewer/api/#keyboard) and
[Wheel](https://exav.org/viewer/api/#wheel).

Passages can be shown highlighted, in a PDF, a Word file, a presentation and in
text, Markdown, JSON or XML: boxes on a page, or a quote the viewer finds in the text (case, accents,
spaces, punctuation and words cut at the end of a line do not matter). The
view goes to `focusHighlight`, or the first, on open; the `ref` goes to
another from the host. See
[Highlights](https://exav.org/viewer/api/#highlights).

```tsx
const viewer = useRef<ViewerBodyHandle>(null);
const file = {
  id: "rc-42",
  name: "rc.pdf",
  source: { url: "/files/rc.pdf" },
  highlights: [
    { id: "deadline", page: 4, text: "Date limite de réception des offres", label: "Deadline" },
    { id: "price", page: 7, rects: [{ x: 0.12, y: 0.41, width: 0.5, height: 0.018 }] },
  ],
  focusHighlight: "deadline",
};
<ViewerBody ref={viewer} file={file} />;
viewer.current?.goToHighlight("price");
```

The sandboxed mode: publish the frame app the package ships, and give
`sandbox` instead of `plugins`. The engines are the frame's own, so no peer
dependency is needed. Serve the frame with the headers the
[Security](https://exav.org/viewer/security/#serving-the-frame)
page lists, ideally from a domain of its own.

```ts
// vite.config.ts
export default { plugins: [exavViewer({ frameDir: "exav-frame", frameOrigin: "https://app.example.com" })] };
```

For other bundlers, `npx exav-viewer-assets public/exav-viewer --frame
public/exav-frame` copies the frame. To copy it by hand, with its engines and
fonts, see [Integration](https://exav.org/viewer/integration/#copying-the-frame-by-hand).

The frame is published with every engine (about 40 MiB). The plugin's
`formats: ["pdf", "image"]` publishes the files of those formats' engines only, and
the frame opens no other format; give the viewer the same list in `sandbox`
(`formats`). The sizes are on the
[Integration](https://exav.org/viewer/integration/#a-frame-for-some-formats-only) page.

```tsx
import { SandboxedViewerProvider } from "@exav/viewer/react/sandbox";

<SandboxedViewerProvider sandbox={{ url: "/exav-frame/index.html" }} locale="en">
  <ViewerBody file={file} />
</SandboxedViewerProvider>
```

The converted formats in the frame: name them, `sandbox={{ url, formats:
BUILTIN_ORDER }}`. For an external converter, install it where the frame
is built and give `exavViewer({ frameDir, externalConverter: "<package>" })`
its name (it is copied beside the frame app, and the frame's
`conversion.externalConverter` names it).

The host reads each file for the frame: a PDF or a ZIP by HTTP range
requests, as the frame asks for parts, the rest whole. Video, audio and
images can go to the frame by URL instead, from origins written into its
policy when it is deployed (`mediaOrigins`, `--media-origin`) and given to
the viewer as `sandbox.origins` (see `delivery` in the
[Integration](https://exav.org/viewer/integration/#how-the-bytes-reach-the-frame)
page).

Without React:

```ts
// It lays out the engines' surfaces as well as the default UI: import it with or without React.
import "@exav/viewer/styles.css";
import { createViewer } from "@exav/viewer";
import { pdf } from "@exav/viewer/pdf";

const viewer = createViewer({ plugins: [pdf()] });
const session = viewer.mount(element, { id: "1", name: "report.pdf", source: { url: "/files/report.pdf" } });
// While loading: what it is doing (`step`: "file", "engine", "convert"...) and how far (`progress`, 0 to 1)
session.status.subscribe((s) => console.log(s.phase, "step" in s && s.step, "progress" in s && s.progress));
// later
session.destroy();
```

`createSandboxedViewer` from `@exav/viewer/frame` gives the same sessions
for files in the frame. A host can draw every control itself from their
controllers (pages, zoom, sheets, a player's controls, thumbnails,
printing) with no React and no stylesheet in its page; the frame takes the
page's colours and hands back the arrow keys and Escape. See
[Integration](https://exav.org/viewer/integration/#a-host-that-draws-its-own-ui)
and `demo/headless.html` in the repository.

Other bundlers: copy the assets with the command the package installs, and
serve the directory as the viewer's `assetBase` (default `/exav-viewer/`):

```bash
npx exav-viewer-assets public/exav-viewer
# and the sandboxed frame app (--media-origin, --connect-origin: repeatable)
npx exav-viewer-assets public/exav-viewer --frame public/exav-frame --frame-origin https://app.example.com
```

The files are under versioned directories, so `assetBase` can be served
`Cache-Control: immutable`. With an `externalConverter` they include that
package's published files under `converters/<name>/<version>/`. The
package's own wasm, workers and fonts are
referenced with `new URL("...", import.meta.url)`, which Vite, webpack 5 and
Parcel follow and emit; Rollup and esbuild need a plugin for it.

Content-Security-Policy, for every format in the page (in the sandboxed
mode the page needs only `frame-src` and `child-src` naming the frame's
origin, which has its own policy):

```
default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';
img-src 'self' blob: data:; font-src 'self' blob: data:; media-src 'self' blob:;
worker-src 'self'; connect-src 'self' blob: data:; object-src 'none'
```

The demo is served with this policy, its frame with the
frame's, and its browser tests fail on any violation.

## Licence

MIT. The Office modules hold a modified copy of BetterOffice, under
Apache-2.0. The DWG module contains the NewStroke font (CC0-1.0) and encoding_rs,
whose WHATWG data is BSD-3-Clause; the bundled fonts are under the SIL Open
Font License. See NOTICE and LICENSES/. The engines installed beside the
package keep their own licences (MIT); an external converter you install keeps
its own.
The sandboxed frame app
(`dist/frame/app/`) bundles them, with their licence files in its
`licenses/`.
