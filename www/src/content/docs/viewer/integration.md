---
title: Integration
description: "Serving @exav/viewer's assets: the Vite plugin, other bundlers, caching, offline use with a service worker, the reverse proxy and the Content-Security-Policy."
---

`@exav/viewer` fetches nothing from another origin. In the page, its files
reach the browser two ways, and a host deals with each once. In the
sandboxed mode, the frame carries its own ([below](#the-sandboxed-frame)).

## Two kinds of files

**The package's own**: its wasm modules, its workers, the fonts the
drawing renderer uses. The code references each one with
`new URL("...", import.meta.url)`, so the host's bundler finds them, gives
them hashed names and emits them with the rest of the build. A host does
nothing for these. They are fetched when the first file of their format
opens: the DWG module only when a drawing does, the spreadsheet converter
only when an XLS, ODS or Numbers file does, and so on. Word, Excel and
PowerPoint files each load a module of exav's Office engine. The modules, as
built from the current source:

<!-- sizes:wasm -->
| Module | Opens | Size | Brotli | Gzip |
| --- | --- | --- | --- | --- |
| `exav_viewer_image` | TIFF, BMP, ICO, PNM, QOI, DDS, farbfeld, HDR, JPEG 2000, JBIG2, JPEG XL, camera RAW | 2,666,686 | 797,056 | 1,019,824 |
| `exav_viewer_dwg` | DWG, DXF | 994,368 | 395,010 | 493,473 |
| `exav_viewer_model` | IFC, STEP, STL, OBJ, PLY, glTF | 681,012 | 243,109 | 303,052 |
| `exav_viewer_threemf` | 3MF | 274,116 | 118,461 | 136,004 |
| `exav_viewer_text` | Every text file (its encoding, and whether it is text), Markdown, JSON, XML and diffs | 219,562 | 80,033 | 97,138 |
| `exav_viewer_dicom` | DICOM files | 734,353 | 295,225 | 359,771 |
| `exav_viewer_invoice` | UBL, CII, ZUGFeRD 1.0 and FatturaPA invoices | 303,711 | 149,651 | 188,047 |
| `exav_viewer_sheets` | XLS, ODS, FODS, Numbers, SpreadsheetML 2003, HTML tables, SYLK, to XLSX | 1,326,182 | 508,167 | 624,023 |
| `exav_viewer_slides` | PPT, ODP, FODP, Keynote, ODG, Visio (VSDX), to PPTX | 1,060,572 | 446,321 | 538,483 |
| `exav_viewer_docs` | DOC, ODT, FODT, RTF, Pages, to DOCX | 1,123,820 | 439,931 | 539,414 |
| `exav_viewer_table` | CSV, TSV, to XLSX | 239,298 | 100,782 | 115,671 |
| `exav_viewer_office_docx` | DOCX | 9,775,488 | 2,910,536 | 4,025,172 |
| `exav_viewer_office_xlsx` | XLSX | 4,675,916 | 1,549,736 | 2,024,762 |
| `exav_viewer_office_pptx` | PPTX | 4,576,336 | 1,523,241 | 2,012,647 |
| `exav_viewer_sniff` | What a file is, from its first bytes (exav's own detection), a DOCX, XLSX or PPTX's ZIP directory (exav-unpack's ZIP reader), and which Office formats a compound file or a ZIP is | 211,493 | 95,356 | 108,649 |
| `exav_viewer_pdf` | PDF | 5,013,399 | 1,440,813 | 1,956,780 |
<!-- /sizes:wasm -->

Sizes are in bytes, of the files in the package's `wasm/`; a server that
compresses sends about the brotli or gzip column. The table is written from
the build (`npm run sizes`), not by hand.

**JPEG XL** is in `exav_viewer_image` with the other decoders. Its decoder
is about 0.8 MB of that module's 2 MB, and a page that opens a TIFF
fetches it too.

**The predefined CMaps** of Chinese, Japanese and Korean PDFs are not in
`exav_viewer_pdf`: they are `wasm/cmaps.brotli` (250,740 bytes, already
compressed; its licence is `wasm/cmaps.LICENSE.txt`), which the engine
fetches when a page names one. **The substitutes of the 14 standard fonts** are
kept apart in the same way, one file for each: `wasm/Foxit*.pfb` (15 to 30 KB,
licence `wasm/foxit.LICENSE.txt`). A bundler that follows `new URL` emits these
with the package's other files, and the sandboxed frame has them in `fonts/`.

**The external converter's files**, which no import reaches, when a host
names one ([The external converter](#the-external-converter)). They come from
the host's own `node_modules` and are copied into the viewer's `assetBase`
(default `/exav-viewer/`), under `converters/<name>/<version>/`, with a
`manifest.json` saying where each is. Everything under `assetBase` but
`manifest.json` can be cached forever.

## Peer dependencies

The engines the package does not write are peer dependencies, all optional:
a host installs the ones for the formats it opens, and none for the
sandboxed frame, which carries its own. What each adds, as the frame bundles
it (minified, with the workers, wasm and runtime files it brings); a host's
bundler gives about the same. PDF, Word, Excel and PowerPoint need no peer:
exav's engines ship in the package, and each format loads its own module. The
table is written from the build (`npm run sizes`):

<!-- sizes:peers -->
| Peer | Range | Tested with | Needed for | Size | Brotli | Gzip |
| --- | --- | --- | --- | --- | --- | --- |
| `three` | `>=0.170.0 <1` | 0.186.1 | IFC, STEP, STL, OBJ, PLY, glTF, 3MF | 754,038 | 157,011 | 193,026 |
| `@exav/unpack-wasm` | `>=0.0.3` | 0.0.4 | Archives | 2,759,039 | 967,760 | 1,243,948 |
| `react`, `react-dom` | `^19.0.0` |  | The React components (`@exav/viewer/react`); the host's own React, not measured |  |  |  |
<!-- /sizes:peers -->

## Vite

```ts
// vite.config.ts
import { exavViewer } from "@exav/viewer/vite";

export default { plugins: [exavViewer()] };
```

The plugin:

- writes `manifest.json` into the build under `exav-viewer/`, with an external
  converter's files, and serves them from `node_modules` in development (a
  missing file there is a 404, never the SPA's `index.html`);
- keeps `@exav/viewer` and `@exav/unpack-wasm` out of
  the dev pre-bundler, which would move their code away from the wasm
  beside it;
- builds workers as ES modules.

`assetDir` (default `"exav-viewer"`) changes the directory. It is under
Vite's `base`, so with `base: "/app/"` the viewer's `assetBase` is
`"/app/exav-viewer/"`:

```tsx
<ViewerProvider plugins={plugins} assetBase={`${import.meta.env.BASE_URL}exav-viewer/`}>
```

## Other bundlers

The package installs a command that does the copy:

```bash
npx exav-viewer-assets public/exav-viewer            # from the current project
npx exav-viewer-assets dist/exav-viewer --root ../app
```

Run it at build time, so the copy follows the external converter's version,
and serve the directory at `assetBase`.

The package's own files: webpack 5 follows `new URL("...", import.meta.url)`
and `new Worker(new URL(...))` as they are, with no configuration (the
package's tests build a page with it and draw a DWG and a TIFF), and Parcel
does too. Rollup needs `@web/rollup-plugin-import-meta-assets`, and esbuild
a plugin for it; workers must be bundled as ES modules.

## The sandboxed frame

In the sandboxed mode ([Security](/viewer/security/)) the
engines run in a page of their own, already built in the package. The Vite
plugin, or the `exav-viewer-assets` command, puts it in one directory with
every engine and its runtime files. The host serves that directory, with its
headers, and points the viewer at its `index.html`:

```ts
// vite.config.ts: published under `${base}exav-frame/`
export default { plugins: [exavViewer({ frameDir: "exav-frame", frameOrigin: "https://viewer-frame.example-files.com" })] };
```

```bash
# other bundlers
npx exav-viewer-assets public/exav-viewer --frame public/exav-frame --frame-origin https://viewer-frame.example-files.com
```

```tsx
import { SandboxedViewerProvider } from "@exav/viewer/react/sandbox";

<SandboxedViewerProvider sandbox={{ url: "https://viewer-frame.example-files.com/exav-frame/index.html" }}>
```

`frameOrigin` is where the frame will be served from: it is written into
the frame's policy for Safari, which matches `'self'` against nothing in an
opaque origin. In development and `vite preview` the plugin serves the
frame with its headers; in production, the host's server sets them
([Serving the frame](/viewer/security/#serving-the-frame)),
or the frame's meta tag carries the policy on a static host.

The frame does not use `assetBase` or the host's peer dependencies: in this
mode a host installs `@exav/viewer` and, for the default UI, React.

### Copying the frame by hand

The plugin and the command are the simplest way. Without them, copy the page,
the engines and the fonts into one directory. The package holds the engines
and the fonts once, for both modes:

```bash
viewer=node_modules/@exav/viewer
frame=public/exav-frame

mkdir -p $frame/fonts
cp -R $viewer/dist/frame/app/. $frame/
cp $viewer/wasm/*_bg.wasm $frame/
cp $viewer/assets/fonts/*.woff2 $viewer/wasm/cmaps.brotli $viewer/wasm/Foxit*.pfb $frame/fonts/
```

Copy all of it again at each upgrade. Without the engines the page loads but
files do not open, and the browser's console names the missing module.
Without the fonts, files open with some of their text drawn in other fonts or
as boxes; for a PDF or an Office document the console names the missing font.
The page copied this way has no `frameOrigin`, which Safari needs: use the
plugin or the command to support it.

### A frame for some formats only

Published as above, the frame has every engine, and a host that opens PDFs
and images does not need the Office engines, the CAD renderer or the
archive reader. The plugin's `formats` option (`--format` for the command
line) publishes the files of the engines that open the formats it names,
and nothing else:

```ts
// vite.config.ts
exavViewer({ frameDir: "exav-frame", formats: ["pdf", "image"] });
```

```bash
# other bundlers
npx exav-viewer-assets public/exav-viewer --frame public/exav-frame --format pdf --format image
```

Give the viewer the same list (`sandbox={{ url, formats: ["pdf", "image"] }}`),
so that it offers a download for the files the frame does not open: the
viewer decides that in the page, before the frame is asked, so it cannot
read the list from the frame. A file of a format the frame was published
without still ends in the viewer's error, not in a request that is never
answered: the frame says which formats it was published for when it starts,
and the error names the `formats` option. It builds no plugin for the others.

A frame is made of engines, not formats: one that opens `stl` opens `obj`,
`ply` and `gltf` too, which share its files, and `dwg` and `dxf`, `xlsx`
and `csv`, `rtf`, `doc` and `odt` go together in the same way. A converted
format brings the viewer that shows its result (`ppt` brings PowerPoint,
`rtf` Word), and, where an `externalConverter` is published with the frame,
PDF and Excel, which are what an external converter answers with. What
each costs, as built from the current source (the table is written from the
build with `npm run sizes`; formats of different engines add up, less what
they share, the Office viewers' common code above all):

<!-- sizes:frame -->
| A frame for | `formats` | Size | Brotli | Gzip |
| --- | --- | --- | --- | --- |
| The frame itself, in every one |  | 1,891,186 | 347,370 | 393,180 |
| PDF | `pdf` | 9,469,766 | 4,120,755 | 4,710,966 |
| Images: PNG, JPEG, WebP, GIF, SVG and the formats of the image module | `image` | 4,794,375 | 1,248,840 | 1,531,729 |
| DWG, DXF | `dwg` | 5,442,703 | 3,070,109 | 3,242,533 |
| IFC | `ifc` | 3,604,419 | 864,024 | 1,022,243 |
| STEP | `step` | 3,605,505 | 864,630 | 1,022,946 |
| STL, OBJ, PLY, glTF | `stl` | 3,607,468 | 865,159 | 1,023,350 |
| 3MF | `3mf` | 3,194,788 | 739,361 | 855,036 |
| Electronic invoices | `invoice` | 2,683,945 | 691,938 | 808,985 |
| DICOM | `dicom` | 2,867,360 | 748,451 | 873,395 |
| Word | `docx` | 14,258,568 | 5,601,619 | 6,791,623 |
| Excel, CSV | `xlsx` | 9,395,276 | 4,341,093 | 4,906,359 |
| PowerPoint | `pptx` | 9,058,988 | 4,214,276 | 4,779,023 |
| XLS, ODS, Numbers | `xls` | 10,730,746 | 4,852,682 | 5,534,176 |
| PPT, ODP, Keynote, ODG, Visio | `ppt` | 10,129,037 | 4,664,043 | 5,321,344 |
| DOC, ODT, RTF, Pages | `rtf` | 15,391,786 | 6,044,989 | 7,334,858 |
| Markdown, text | `text` | 2,345,651 | 530,562 | 607,671 |
| Archives | `archive` | 4,911,378 | 1,424,669 | 1,762,546 |
| Video, audio | `video` | 2,110,523 | 445,033 | 504,403 |
| Every format |  | 42,028,973 | 14,932,564 | 18,772,113 |
<!-- /sizes:frame -->

The core is the page, its policy and the code that decides which engine
opens a file; the engines' own code is loaded only when a file of their
format opens, in a frame with all of them as in one with few. What the
subset saves is what the host serves and a service worker precaches, and
the licences it has to carry: `licenses/README.txt` in the frame lists the
packages that are in it.

### How the bytes reach the frame

By default the host page reads the file (a URL is fetched from there, with
its `init`, and a `resolve` source is signed there) and the frame never
fetches it:

- a PDF or an archive is read by ranges: the host asks the server for the
  parts the frame needs (a PDF's pages on screen, a ZIP's central
  directory and the members opened) and passes them over. A ZIP's
  directory is read by @exav/unpack-wasm's ZIP reader, which says which
  bytes of the end it needs and where the members' local headers are, so
  that those are asked for together. The server must
  answer range requests (`206`, `Content-Range`; across origins,
  `Access-Control-Expose-Headers: Content-Range`); one that does not gets a
  whole download, and the viewer says so (the `source_read_whole` warning).
  Local files are sliced. Formats other than ZIP are read whole, and so is a
  ZIP the frame cannot read by ranges.
- every other file goes whole.

For a video to stream and seek, or an image to load as the browser loads
one, the frame can be given the file's URL instead. Its origin must be in
the frame's policy, written when the frame is deployed, and in the viewer's
`origins`:

```ts
// vite.config.ts
exavViewer({ frameDir: "exav-frame", frameOrigin, mediaOrigins: ["https://media.example-files.com"] });
```

```bash
npx exav-viewer-assets public/exav-viewer --frame public/exav-frame --frame-origin https://viewer-frame.example-files.com \
  --media-origin https://media.example-files.com
```

```tsx
const sandbox = {
  url: "https://viewer-frame.example-files.com/exav-frame/index.html",
  origins: { media: ["https://media.example-files.com"] },
};
```

Video, audio and images on that origin then go by URL; a URL elsewhere, one
with `init`, or one longer than 2,048 characters, still goes whole. `delivery: { media: "url" }` makes it a
requirement: any other address is an error. The frame's elements request it
without CORS and, from an opaque origin, without cookies the browser would
count on: use public or signed URLs.

A PDF can also go by URL, fetched by the PDF engine in the frame with range
requests: `delivery: { pdf: "url" }`, with its origin in `connectOrigins` /
`--connect-origin` and `origins.connect`. The server answers CORS to any
origin (`Access-Control-Allow-Origin: *`), allows the `Range` header and
exposes `Accept-Ranges`, `Content-Range` and `Content-Length`. This lets a
compromised frame read what that origin serves to anyone
([Security](/viewer/security/#how-a-file-reaches-the-frame)).

```ts
createSandboxedViewer({
  url,
  delivery: { media: "url", images: "blob", pdf: "ranges", archive: "ranges" },
  origins: { media: ["https://media.example-files.com"], connect: [] },
});
```

The frame reports its policy when it starts, and the viewer refuses one
whose origins differ from its `origins`: rebuild the frame with the same
flags after changing them.

### A host that draws its own UI

The frame draws the document and nothing else; the rest can be the host's
own components, from a design system say, with no exav React code and no
exav stylesheet in the page. `crates/exav-viewer/demo/headless.html` in the
repository is such a host, in plain DOM:

```ts
import { builtinTranslate, printPictures } from "@exav/viewer";
import { createSandboxedViewer } from "@exav/viewer/frame";

const viewer = createSandboxedViewer({
  url: "https://viewer-frame.example-files.com/exav-frame/index.html",
  options: { media: { controls: "none" } }, // the page draws the player's controls
});
const session = viewer.mount(element, file); // the frame fills `element`
session.status.subscribe(showSpinnerOrError);
session.controllers.subscribe((c) => {
  // c.pages, c.zoom, c.sheets, c.media, c.pictures, c.outline, c.layers, c.archive...
});
```

- Page field, zoom buttons, sheet tabs, player controls, the outline and the
  layers are the page's, driven by the controllers ([Core API](/viewer/api/#controllers)).
- Thumbnails: `c.pictures.render(page, longEdge)` gives an `ImageBitmap`
  drawn by the frame; a `bitmaprenderer` canvas shows it.
- Printing: `printPictures(c.pictures)`.
- Fullscreen: the frame may not; request it on the element that holds it.
- Keys: the arrows and Escape the document does not use reach the page's
  `keydown` listeners from the `<iframe>`.
- Colours: the frame takes the `--exav-viewer-*` custom properties in force where
  it is mounted; map them to the design system's tokens on an ancestor, and
  call `viewer.restyle()` when the page's theme changes.
- Strings: `builtinTranslate(locale)` for exav's own (statuses, warnings,
  archive members), or the host's i18n.
- An archive's open member is a session of its own, in
  `c.archive.get().opened.session`: follow its controllers the same way.

## Choosing the formats

A host imports the plugins of the formats it opens, from their subpaths,
and installs their engines. Nothing else is resolved by its bundler:

```ts
import { pdf } from "@exav/viewer/pdf";
import { image } from "@exav/viewer/image";

const plugins = [pdf(), image({ wasmDecoders: true })];
```

A file of a format no plugin claims is reported by the detector as `null`:
the host offers a download instead. `viewer.detect(info)` answers from the
name and type alone, synchronously, to decide before opening anything.
`mount` then reads the first 64 KiB of the file (`sniffBytes`; one range
request for a file given by an address) and opens it as exav's detection
says: a PDF named `.png` is a PDF.

`@exav/viewer/all` imports every plugin, so every peer dependency must be
installed. It leaves out the converted Office formats, which a host names to
open them: `rtf()`, `doc()`, `odt()`, `pages()`, `ppt()`, `odp()`,
`keynote()`, `xls()`, `ods()`, `numbers()`, `odg()` and `visio()` from
`@exav/viewer/office`, with the plugin that shows the result beside them:
`docx()` for text documents, `xlsx()` for spreadsheets, `pptx()` for
presentations and drawings.

```ts
import {
  doc, docx, keynote, numbers, odg, odp, ods, odt, pages, ppt, pptx, rtf, visio, xls, xlsx,
} from "@exav/viewer/office";

const plugins = [docx(), xlsx(), pptx(), rtf(), doc(), odt(), pages(), ppt(), odp(), keynote(), xls(), ods(), numbers(), odg(), visio()];
```

The converters and the Office engine that draws their result are the package's
own wasm modules ([above](#two-kinds-of-files)): a host installs and copies
nothing else. Their options (`converter`, `externalConverter`, `timeoutMs`,
`maxMemory`) are in [Core API](/viewer/api/#plugin-options). In the
sandboxed frame, `sandbox.formats` must name them: `formats: BUILTIN_ORDER`
(from `@exav/viewer`) lists every format.

## The external converter

The package's converters do not read every format the plugins above claim.
These go to an external converter, a module the host installs and names:

- binary Visio (`.vsd`, `.vst`) and Visio 2003 XML (`.vdx`, `.vtx`), CorelDRAW,
  Publisher, PageMaker, FreeHand, QuarkXPress, Zoner Draw and WordPerfect
  Graphics (`visio()`, `coreldraw()`, `publisher()`, `pagemaker()`,
  `freehand()`, `quarkxpress()`, `zonerdraw()`, `wpg()`);
- a spreadsheet saved as .xls that is not one (a CSV or a DIF, say), through
  `xls()`.

With none set, such a file ends in the `needs_converter` error, with the
format's name.

`converter` chooses the order, and whichever goes first, a file it cannot
read goes on to the other when both are there. By default the package's
converters go first for spreadsheets, presentations and drawings, and the
external converter for text documents (DOC, ODT, RTF, Pages) when there is one,
since the package's `docs` converter is a prototype; the package's converter
reads them when there is none. `"exav"` puts the package's converter first,
`"external"` the external one, for every format, or for each format named:
`converter: { doc: "exav", odt: "external" }` (a format not named keeps the
default). A file the package's converter recognises and cannot convert
(encrypted, too large, damaged, a version it does not read) goes on to the
external converter; where that one fails too, or there is none, it fails with
the package's converter's reason. A file the external converter fails on
goes on to the package's converter for its format.

### Naming it

`externalConverter` is the URL of an ES module (absolute, rooted, or relative
to the page), or the name of a package installed beside the viewer, copied
with the assets:

```ts
// vite.config.ts
export default { plugins: [exavViewer({ externalConverter: "my-converter" })] };
```

```bash
# other bundlers
npx exav-viewer-assets public/exav-viewer --external-converter my-converter
```

The package's published files (`files` in its `package.json`, else all but
`node_modules`) go under `assetBase` in `converters/<name>/<version>/`, with
its `LICENSE` and `NOTICE`, and `manifest.json` lists the entry (`converters`;
the package's `exports["."]` or `main`). The copy fails when the package is
not installed. Then the plugins take its name:

```ts
const conversion = { externalConverter: "my-converter" };
const plugins = [pdf(), xlsx(), visio(conversion), coreldraw(conversion), publisher(conversion), xls(conversion)];
```

The converter's output is shown by the viewer's own `pdf()` or `xlsx()`: they
must be registered too.

### The contract

The module exports `convert`, and may export `prefetch`:

```ts
export function convert(bytes: Uint8Array, options: {
  hint: string;          // what the viewer took the file for: "rtf", "doc", "odt", "pages", "ppt", "odp",
                         // "keynote", "xls", "ods", "numbers", "odg", "visio", "coreldraw",
                         // "publisher", "pagemaker", "freehand", "quarkxpress", "zonerdraw" or "wpg".
                         // A hint: the bytes decide.
  maxMemory?: number;    // bytes, when the host set the `maxMemory` option
  signal?: AbortSignal;  // aborted when the file is closed or `timeoutMs` passes: reject
  onProgress?: (p: ConvertProgress) => void;
}): Promise<{ format: "pdf" | "xlsx"; bytes: Uint8Array }>;

// URLs, relative to the module, that `viewer.prefetch([...])` fetches with it
export function prefetch?(hint: string): string[] | Promise<string[]>;
```

`ConvertProgress` is `{ stage: "download"; loaded; total }` (the module's code
and data arriving, `total` 0 when not known), `{ stage: "start" }`, and
`{ stage: "load" | "export"; done; total }`. The viewer shows them as the
`engine`, `start`, `read` and `convert` [steps](/viewer/api/#status) of its
status, with a bar where a share is given. A converter that reports nothing
leaves the status at plain loading until it answers.

The module gets a copy of the bytes. The viewer stops waiting after
`timeoutMs` (default 120,000) whether or not the module looks at its signal.
The failures a host can tell apart:

| Error | `kind` | When |
|---|---|---|
| `NeedsConverterError`, the cause of the status error with code `needs_converter` | `"needs-converter"` | no external converter is set for a format only one reads; `format` names it |
| `ExternalConversionError`, the cause of the Office error | `"failed"` | the module rejected, threw, or resolved to something that is not `{ format, bytes }`; its error is the cause |
| `ExternalConversionError`, the cause of the Office error | `"timeout"` | it did not answer in `timeoutMs` |

Both are exported from `@exav/viewer/office`. A minimal module that implements
the contract is `e2e/fixtures/fake-converter.js` in the repository.

### In the sandboxed frame

The conversion options are plain data: `sandbox.options.conversion` takes
`timeoutMs`, `maxMemory`, `converter` (one word, or one per format, as for
the plugins) and `externalConverter`, and the frame checks each. `externalConverter` there is a package name that the frame's
manifest lists, or a path or an `http(s)` URL; anything else is dropped. The
module is imported inside the frame, under the frame's policy, which loads
scripts from the frame's own origin: copy the package beside the frame app
with `exavViewer({ frameDir, externalConverter: "my-converter" })` (or
`--frame` with `--external-converter`), which also adds it to the frame's
manifest.

```tsx
const sandbox = {
  url: "https://viewer-frame.example-files.com/exav-frame/index.html",
  formats: BUILTIN_ORDER,
  options: { conversion: { externalConverter: "my-converter" } },
};
```

## Caching and the reverse proxy

| Path | Cache-Control | SPA fallback |
|---|---|---|
| `assetBase` (`/exav-viewer/`), but `manifest.json` | `public, max-age=31536000, immutable` | excluded |
| `assetBase` `manifest.json` | `no-cache` | excluded |
| the bundle's hashed files (`/assets/` in Vite) | `public, max-age=31536000, immutable` | excluded |

Exclude `assetBase` from the SPA fallback: a missing `.wasm` answered with
`index.html` fails as "expected magic word 00 61 73 6d, found 3c 21 64 6f".
`.wasm` must be served as `application/wasm`, or the browser refuses to
compile it while it downloads. With Caddy:

```
root * /srv
@immutable {
	path /assets/* /exav-viewer/*
	not path /exav-viewer/manifest.json
}
header @immutable Cache-Control "public, max-age=31536000, immutable"
header /exav-viewer/manifest.json Cache-Control "no-cache"
handle /exav-viewer/* {
	file_server
}
handle {
	try_files {path} /index.html
	file_server
}
```

## Offline

With a service worker that precaches the build (Workbox's `globPatterns`),
the bundle is cached: every engine's code, workers, wasm and fonts.
`assetBase` holds an external converter's files, which a precache list is
better without; cache them as they are used, and warm them with `prefetch`:

```ts
// workbox, in vite-plugin-pwa's `workbox` options
globIgnores: ["exav-viewer/**"],
runtimeCaching: [
  {
    urlPattern: ({ url }) => url.pathname.startsWith("/exav-viewer/") && !url.pathname.endsWith("/manifest.json"),
    handler: "CacheFirst",
    options: { cacheName: "exav-viewer", expiration: { maxEntries: 1000 } },
  },
  { urlPattern: ({ url }) => url.pathname === "/exav-viewer/manifest.json", handler: "NetworkFirst" },
],
```

```ts
// once online, for the formats the user will open offline
await viewer.prefetch(["pdf"]);
```

What a precache list should keep out is what is large and used only when a
file of its format is opened: the engines' workers and wasm (`*.worker-*.js`,
`*_bg-*.wasm`, whose names keep a stable prefix after the bundler hashes
them), `three` and the CAD fonts (the wasm
[sizes](#two-kinds-of-files) are above). They are in the bundle's directory,
not in `assetBase`, so they need a runtime rule of their own:

```ts
// hashed names, in Vite's default `assetsDir`
{ urlPattern: ({ url }) => url.pathname.startsWith("/assets/"), handler: "CacheFirst", options: { cacheName: "assets" } },
```

`prefetch` loads each format's code and fetches what its plugin needs, six
at a time. For PDF: the engine's worker and module, the Latin and
standard fonts and the CMaps.
The `@exav/fonts` package is not fetched: precache it if files that need it
(Calibri, Cambria, Chinese, Japanese, Korean, other scripts, symbols,
mathematics, emoji) must open offline. Each format is done once per page, and one
whose fetch failed is tried again on the next call.

In the sandboxed mode a hidden frame does the fetching and the browser's HTTP
cache keeps the files, so serve the frame under a path with the package's
version and `max-age=31536000, immutable`. This is tested in Chromium.

## Content-Security-Policy

In the sandboxed mode, the host page runs no engine: its policy needs
`frame-src` and `child-src` naming the frame's origin alone, which is also
what keeps the frame from sending anything elsewhere, and the frame has its
own ([Security](/viewer/security/#serving-the-frame)). A page whose
policy refuses the frame fails the session at once, naming the origin to
add. In the page, every format needs:

```
default-src 'self';
script-src 'self' 'wasm-unsafe-eval';
style-src 'self';
img-src 'self' blob: data:;
font-src 'self' blob: data:;
media-src 'self' blob:;
worker-src 'self';
connect-src 'self' blob: data:;
object-src 'none';
base-uri 'self'
```

- `'wasm-unsafe-eval'` lets the page compile WebAssembly: the engines'
  modules run in its workers. It does not allow `eval`.
- `blob:` in `img-src` and `media-src`: a file given as a `Blob` or bytes is
  shown from an object URL the session revokes when it ends.

A PDF's JavaScript does not run: exav's engine has none.

The demo is served with this policy, and its frame with the frame's; its
browser tests run each file both ways and fail on any violation a page or
frame reports.

## Files and where their bytes come from

```ts
{ id: "42", name: "plan.dwg", source: { url: "/files/42" } }              // fetched by the engine
{ id: "42", name: "plan.dwg", source: { blob: file } }                    // a File from an <input> or a drop
{ id: "42", name: "plan.dwg", source: { bytes } }                         // a Uint8Array
{ id: "42", name: "plan.dwg", source: { resolve: (signal) => sign(42) } } // a URL signed when opened
{ id: "42", name: "plan.pdf", source: { ranges: { size, read } } }         // read by offset, on demand
```

`id` is the file's identity: a new id is a new session, which frees the
previous one's workers and WebGL context. `type`, when the host knows it,
is trusted over the extension; `path` (a storage key a user cannot rename)
over `name` for the extension. A `url` source is fetched by the engines
that stream (PDF, `<img>`, `<video>`) and read whole by the others.
`init` passes headers or credentials to the fetch: a PDF or an image with
`init` is then read whole rather than streamed, as the requests of the PDF
engines and of `<img>` do not carry it. `<video>` and `<audio>` cannot either: give
them a URL that needs no headers (a signed one, through `resolve`). A
`ranges` source is read by the PDF engines and the ZIP reader as they need it, and
whole by the other engines. A file whose bytes are not there yet has
`source: null` and a `placeholder`.

Files from users are untrusted. Every engine bounds what a file may cost:
the image decoders refuse more than 256 MiB of pixels (`maxDecodeBytes`),
a drawing's layout stops at eight million strokes and fill vertices
(`maxPrimitives`; lower it for devices with little memory) and a DWG's
compressed sections at 512 MiB expanded (`maxDecompressedBytes`) and the
entities read at a million (`maxEntities`), archives
stop at 512 MiB extracted and 20000 members (the `archive()` options), a
document's ZIP at 20000 entries (`maxArchiveEntries`), and a
conversion at 120 seconds (`timeoutMs`) and 1 GiB of memory (`maxMemory`;
exav-render's converters count it themselves, up to 1.5 GiB). exav's own
decoders run in workers, and one that fails on a file is replaced for the
next; the page is not affected.
