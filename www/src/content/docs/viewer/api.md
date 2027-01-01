---
title: Core API
description: "@exav/viewer without React: the viewer, files and sources, sessions, statuses and controllers, detection, and the plugin contract."
---

`@exav/viewer` is the framework-free core. It mounts a file into an element
and reports on it through stores; it draws no chrome. `@exav/viewer/react`
is one UI on top of it, and a host can write another from the same stores.
With the engines in the page, `@exav/viewer/styles.css` is needed either
way: it lays out what the engines draw into (the drawing's canvas, the PDF's
pages, the image stage) as well as the default UI. In a sandboxed frame the
page needs none: the frame fills the element, and its own page has the
stylesheet. The element given to `mount` must have a size.

## The viewer

```ts
import "@exav/viewer/styles.css";
import { createViewer } from "@exav/viewer";
import { pdf } from "@exav/viewer/pdf";
import { dwg } from "@exav/viewer/cad";

const viewer = createViewer({
  plugins: [pdf(), dwg()],
  assetBase: "/exav-viewer/", // the default
  sniffTimeoutMs: 30_000, // the default
  sniffBytes: 65_536, // the default
  maxExtractedBytes: 512 * 1024 * 1024, // the default
  maxMembers: 20_000, // the default
  maxCompressionRatio: 1000, // the default
});
```

`sniffTimeoutMs` bounds how long exav's detection of a file's first bytes may
take: past it the detection's worker is stopped, a warning is logged, and the
file's name and type decide. A number of milliseconds, `0` for no timeout; it
does not apply to the engines. `createSandboxedViewer` takes the same option.

`sniffBytes` is how many bytes from the start of a file are read to tell what
it is (a PDF named `.png` is a PDF). A file given as a Blob, bytes or ranges is
read in place. A file given by an address is asked for them with a range
request (`Range: bytes=0-65535`, with the source's `init`), once, before the
engine is chosen. A server that ignores the range answers `200` with the whole
file: the first `sniffBytes` of the answer are taken and the rest of it is
cancelled, so the file is not downloaded for this; the engine then fetches it
as it always did. A request that fails (a status other than 200, 206 and 416,
a network or CORS error) is logged, and the file's name and type decide. A
cross-origin server must expose `Content-Range` for the file's size to be
known; without it the detection is told the head only. `0` turns it off: files
are told by their name and type, and no request is made for it. Not asked for:
a file given a `format`.

`detectBytes(name, head)` and the files inside archives use the same size.

`maxExtractedBytes`, `maxMembers` and `maxCompressionRatio` bound a ZIP's
directory before the file reaches its engine. They apply to the ZIP-based
Office formats (DOCX, XLSX, PPTX, ODT, ODS, ODP, ODG, Visio, Keynote, Numbers)
and to archives that are ZIPs. exav's ZIP reader reads the directory from the
end of the file (a file given by an address is asked for its last bytes with a
suffix range request, as for `inspect`), and nothing is inflated: the sizes are
the ones the directory declares. A file past a limit is not opened and ends
in the error `too_large` (the members add up to more than `maxExtractedBytes`),
`too_many_entries` (more than `maxMembers`, directories included) or
`too_compressed` (a member of more than 256 MiB that inflates to more than
`maxCompressionRatio` times its compressed size). The limits and their reasons
are those of exav-unpack's extraction (`max_extracted_bytes`, `max_members`,
`max_compression_ratio`), and the error's `cause` carries its reason. `0` turns
a limit off. A directory the reader cannot open is left to the engine, which
fails on it as before. The plugins keep their own limits, which apply as the
file is read: `archive()` has `maxExtractedBytes` and `maxMembers`, and the Office
plugins `maxArchiveEntries`. Not asked for:
an address when the host gave a `format`, or when `sniffBytes` is `0`; a file
given as a Blob, bytes or ranges is always looked at. `createSandboxedViewer`
takes the same three options and applies them in the frame.

`@exav/viewer/cad` also exports the drawing renderer's helpers
(`isCadSupported`, `layerColor`, `GROUNDS`). A bundle that only lists
plugins imports `dwg` and `dxf` from `@exav/viewer/cad/plugin` instead,
which leaves the renderer out until a drawing is opened.

| Member | |
|---|---|
| `mount(host, file)` | Shows `file` in the element `host` and returns its `Session`. |
| `detect(info)` | The format of a file from its `type`, `path` and `name`, or `null`: synchronous, for deciding between the viewer and a download before anything is fetched. |
| `detectFile(info, head, size?, signal?, tail?)` | The format of a file from its metadata and its first bytes (`sniffBytes`, 65,536 by default, or all of it when shorter), which exav's own detection reads in a worker. The type the bytes give replaces the host's, unless the format the metadata names is one they can be (a `.docx` is a zip). Where the bytes say nothing the viewer opens, or the engine fails, `detect`'s answer stands. A zip that no name claims for another format (none, or an archive's) is the format of its members when `tail(length)` reads the end of the file (null: it cannot) and they make it one Office or OpenDocument package, and only one: a Word package named `.zip` opens as a document, not as an archive. `mount` does this itself. |
| `detectBytes(name, head, size?, signal?)` | `detectFile` for a file known by its name alone: an archive member. |
| `sniff(head, size?, signal?)` | The content type exav's detection gives the first bytes, or `""` (a text file, a format with no viewer, a page without workers). A promise. |
| `inspect(kind, head, size, tail)` | What exav's readers find wrong with a file of format `kind` that failed to open: `"valid"`, `"not-inspected"`, `"signature-mismatch"`, `"invalid-package"` or `"missing-part"`. `tail(length)` reads the end of the file (null: it cannot). A file it cannot judge is `"not-inspected"`, never `"valid"`. |
| `exceeds(kind, head, size, tail)` | The limit (`code`: `"too_large"`, `"too_compressed"` or `"too_many_entries"`, and `reason`) that the ZIP directory of a file of format `kind` goes past, or `null`. Arguments as `inspect`. |
| `limits` | `maxExtractedBytes`, `maxMembers` and `maxCompressionRatio`, as resolved (0: none). |
| `headBytes` | `sniffBytes`. |
| `table()` | The whole detection table as JSON (the matchers, the unknown types and the container types), for a server-side copy. |
| `prefetch(formats)` | Fetches what it takes to open files of these formats offline: the detection's worker, and for each format its code, workers, modules and fonts, with those of the format a converted one is shown as ([Integration](/viewer/integration/#offline), which says what stays out). |
| `plugins`, `assetBase` | As given. |

Plugins are matched in the order given. The order of `allPlugins()` is
`BUILTIN_ORDER`.

## The viewer in a sandboxed frame

```ts
import { createSandboxedViewer } from "@exav/viewer/frame";

const viewer = createSandboxedViewer({
  url: "https://viewer-frame.example-files.com/exav-frame/index.html",
  formats: ["pdf", "image", "dwg", "dxf"], // default: every built-in format but the converted Office ones (BUILTIN_ORDER names all); a frame published with the plugin's `formats` opens those only
  options: { cad: { ground: "dark" }, image: { maxDecodeBytes: 128 * 2 ** 20 } },
  confirmLink: (url) => window.confirm(`Open ${url}?`), // the default asks the same
});
```

The same `Viewer`, whose `mount` puts each file in a frame of its own
([Security](/viewer/security/)): sessions, statuses and
controllers behave as above, every value checked as it comes from the
frame. The differences:

- `options` are the plugins' options that are plain data (`FrameOptions`):
  no `overlay`, `detail` or `onTap`, and so no `image` controller.
  `options.text` (`kinds`, `extensions`, as for `text()`) chooses which text
  opens, in the page's detection and in the frame's, archive members
  included; what `text()` refuses throws a `RangeError` when the viewer is made.
- `plugins` is empty and `assetBase` is `""`: the engines are the frame's.
  `prefetch` has a frame that is not shown fetch them, then removes it: the
  browser's HTTP cache is what keeps them, so the frame's files must be served
  as cacheable (under a path with the package's version), and WebKit does not
  give a sandboxed frame back what it fetched. `detectFile`, `detectBytes` and
  `sniff` go by the name and type alone: the page holds no detection module
  (the frame tells the files it is given).
- `confirmLink(url, file)` decides on a link the user followed in a
  document: absolute `http:` and `https:` URLs and `mailto:` addresses only
  reach it, and it is opened with `noopener,noreferrer` (a `mailto:` one in
  the mail program) when it resolves `true`. A link the user
  did not just click or press a key for is dropped without a question, as
  is one that comes while a question is open.
- `confirmSave(name, bytes, file)` decides on a file held in an invoice or a
  PDF that the user asked to save: `name` is the name it will be saved under,
  with what a file name may not show replaced by `_`, and `bytes` its size.
  By default the browser's `confirm`, in the language of `options.locale`, or
  the browser's. As for links, a request the user did not just click or press
  a key for is dropped, as is one that comes while a question is open.
- `linkQuietMs` (default 2,000, `0` for none): after each answer to either
  question, the frame's links and save requests are dropped for this many
  milliseconds, so that a frame cannot ask again at once.
- `startTimeoutMs` (default 20,000, `0` for none): a frame that has not
  answered by then is reported as an error.
- `frameTimeoutMs` (default 30,000, `0` for none): once the frame is ready,
  the page pings it every third of this value, and the session fails when a
  ping stays unanswered this long (the frame crashed, navigated away, or its
  main thread hangs). A tick the browser delays, in a hidden or frozen tab,
  restarts the wait rather than counting against the frame.
- `sniffTimeoutMs` (default 30,000, `0` for none) and `sniffBytes` (default
  65,536, `0` for none): as for `createViewer`. The frame tells what a file is
  from its first bytes, so a PDF named `.png` is shown as a PDF there too
  ([Security](/viewer/security/#serving-the-frame)); the page runs no
  detection of its own. The page sends the bytes where it reads the file
  anyway: one it holds, or one given by an address that it fetches for the
  frame (`delivery` "blob" or "ranges"), with a range request. Given the
  address (`delivery` "url"), the frame reads them itself where its policy
  lets it fetch it (a PDF, an image on an origin that is also a connect
  origin); video and audio, and an image on a media origin alone, are told by
  their name and type. Past `sniffTimeoutMs` without an answer, the name and
  type decide. The frame uses the same two values for the files inside an
  archive.
- `maxExtractedBytes`, `maxMembers` and `maxCompressionRatio`: as for
  `createViewer`; the frame applies them to the ZIP directory of an Office
  file or an archive before opening it, and reports `too_large`,
  `too_many_entries` or `too_compressed`.
- `delivery` (`Delivery`): how each kind of file reaches the frame,
  `{ media?: "url" | "blob", images?: "url" | "blob", pdf?: "ranges" | "blob" | "url", archive?: "ranges" | "blob" }`.
  Defaults: PDF and archives `"ranges"`, video, audio and images `"url"`
  when the file's URL is on an `origins.media` origin, `"blob"` otherwise
  and for every other format
  ([what each lets the frame do](/viewer/security/#how-a-file-reaches-the-frame)).
- `origins` (`FrameOrigins`): `{ media?: string[], connect?: string[] }`,
  the origins the frame's policy names, as it was deployed
  ([Integration](/viewer/integration/#how-the-bytes-reach-the-frame)).
  A frame reporting other ones is an error.
- `keys` (default `NAV_KEYS`: Escape, the arrows, Page Up and Down, Home,
  End): the keys handed back from the frame when the document does not use
  them, dispatched as a `keydown` on the `<iframe>` that bubbles to the
  page's own listeners, so that arrows move between files and Escape closes
  the viewer while the focus is in the document. An arrow the document
  scrolls with stays in the frame. Never a key with Ctrl, Alt or Meta,
  never one that types, at most 30 a second, with `isTrusted` false; `false`
  takes none.
- `theme` (default `"inherit"`): the frame's colours and sizes. The frame's
  page does not inherit the host's styles, so with `"inherit"` the `TOKENS`
  in force where each file is mounted are read, resolved to plain values
  (`themeOf(element)`) and sent to it: the page's CSS custom properties
  restyle the document's own surfaces (a text file, Markdown, an archive
  member) as they restyle the default UI, and the frame takes the page's
  colour scheme. A `FrameTheme` sets them instead; `null` keeps the frame's
  defaults. `viewer.restyle()` sends them again to every frame shown, after
  the page's theme changed; with `"inherit"`, a change of the device's
  colour scheme does so by itself.
- `maxWorkPerSecond` (default 500,000, `0` for none): the work of what the
  frame may send in any second. A message costs 250, plus 1 for each object
  and array, plus 1 for each 512 bytes (8 for each value, the length of each
  string and key, the byte length of each buffer): a long string is cheap to
  handle, a hundred thousand objects are not. It is weighed before it is
  checked, by one walk and without serialising it. A frame that goes past the
  budget, or sends an object the protocol never carries (an `ImageData`, a
  `Date`), has its session failed at once, with the document's error code and
  a `cause` naming the option, and its frame removed.
- `maxTextChars` (default 1,024: a name or a text, such as a layer, an
  outline title, a sheet or a property value), `maxPathChars` (4,096: an
  archive member's name, a path), `maxUrlChars` (2,048: a link, an address
  given to the frame), `maxListItems` (100,000: the items of one list; above
  100,000 it also raises the highest page number taken from the frame),
  `maxHighlights` (1,000: the highlights of one list) and `maxWarnings` (64:
  the entries of a list of warnings), each `0` for none: the limits on each
  field of what the frame sends, which the page also holds to what it gives
  the frame (`maxUrlChars`, `maxHighlights`). The frame is told them, and
  cuts the names and lists it can to them (an archive's member list too, which
  then says how many members there are: `total`); a message that still goes
  beyond one is dropped whole. `maxHighlights` bounds the list on the wire only: the
  frame draws the first 1,000 highlights of a document at most.

`createSandboxedViewer` throws on a delivery it does not know, an origin
that is not `scheme://host[:port]`, `"url"` without an origin to allow
it, or a limit that is not a whole number of 0 or more.

`frameHeaders(frameAncestors, origin?, origins?)`, `frameCsp(origin?,
origins?)` and `FRAME_CSP` give the frame's policy and the headers to serve
it with.

## Files

```ts
interface ViewerFile<Meta = unknown> {
  id: string;            // a new id is a new session
  name: string;          // shown, and where the extension is read when `path` is absent
  type?: string;         // the content type the host trusts
  path?: string;         // where the extension is read from: a storage key
  kind?: "file" | "link";
  size?: number;
  source: FileSource | null;
  placeholder?: { state: "pending" | "unavailable"; label?: string };
  tree?: FileTree;       // the files around this one
  format?: FormatId;     // skips detection
  meta?: Meta;           // the host's own data, for options resolved per file
  highlights?: readonly Highlight[];  // passages drawn marked (below)
  focusHighlight?: string;            // the highlight gone to on open; default the first
}

type FileSource =
  | { url: string; init?: RequestInit }
  | { blob: Blob }
  | { bytes: Uint8Array }
  | { ranges: ByteRanges }
  | { resolve: (signal: AbortSignal) => Promise<string | Blob | Uint8Array> };

interface ByteRanges {
  readonly size: number;
  // `length` bytes at `offset`, fewer only past the end of the file
  read(offset: number, length: number, signal: AbortSignal): Promise<Uint8Array>;
}
```

A `ranges` source is read as the PDF engine and the ZIP reader ask for it (a
PDF's pages on screen, an archive's directory and the members opened), and
whole, 4 MiB at a time, by the other engines. The sandboxed frame reads files this
way, over its port.

A `resolve` source that gives an address is resolved again, once per request,
when the server answers 401 or 403 (a signature that expired). That holds for
every request the viewer makes to it: the first and last bytes, the ranges
and the whole file.

### Highlights

Passages of the document drawn marked: boxes the host places on a page, or
a quote the viewer finds in the document's text. On open the view goes to
`focusHighlight`, or to the first highlight, as soon as it is found.

```ts
type Highlight =
  | { id?: string; page: number; rects: Region[]; color?: string; label?: string }
  | { id?: string; page?: number; text: string; color?: string; label?: string };

interface Region { x: number; y: number; width: number; height: number }  // fractions of the page, top left origin
```

- `page` is 1-based. With `rects`, the page the boxes are on, in fractions
  of the page as shown (its rotation applied). With `text`, the page
  searched first, then the pages next to it, then the others.
- `text` is matched without case, accents, spaces or punctuation, ligatures
  split ("ﬁ", "œ"), so that a word cut by a hyphen at the end of a line, or
  a quote whose spaces or punctuation differ, is found. `...` or `…` stands
  for text left out: the parts are found in order. A quote is found on one
  page; one that runs over two is not.
- `id` names it for `focusHighlight` and `controllers.highlights.goTo`;
  default its index in the list, as a string (`"0"`).
- `label` is its accessible name and the boxes' tooltip; without one, a
  quote's own text is its name. `color` is any CSS colour; the default is
  `--exav-viewer-highlight` ([Styles](/viewer/react/#styles)).

Boxes on one line that touch or nearly touch are drawn as one. The boxes are
laid out in fractions of their page, so they follow the zoom and the scroll,
and let the pointer through to the text, which stays selectable. A PDF draws
them over the page, multiplied with it; a text or Markdown file wraps the
quote in `<mark>` elements (boxes, which need pages, are not drawn there).

| Format | Boxes (`rects`) | Quotes (`text`) |
|---|---|---|
| PDF, and a file an external converter turns into a PDF | yes | yes, in the page's text: a scanned page with no text has none |
| Text, Markdown, JSON, XML, source code | no | yes |
| Word, PowerPoint | yes | yes, in the page's or slide's text |
| Excel, CSV, images, drawings, models | no | no: the list is ignored |

The `highlights` controller (below) holds each one as found:
`{ id, state, page, rects, color?, label?, text? }`, `state` being
`"pending"` while a quote is looked for, `"shown"`, or `"missing"` (not
found, a page the document does not have, boxes in a text). `set(list)`
replaces them without moving the view, and `goTo(id)` brings one into view
(once found, for a quote still pending; its page, for a quote not found that
names one). `current` is the last one gone to, outlined.

```ts
const session = viewer.mount(element, {
  id: "dce-42",
  name: "rc.pdf",
  source: { url: "/files/rc.pdf" },
  highlights: [
    { id: "deadline", page: 4, text: "Date limite de réception des offres : 12 mars 2027", label: "Deadline" },
    { id: "price", page: 7, rects: [{ x: 0.12, y: 0.41, width: 0.5, height: 0.018 }] },
  ],
  focusHighlight: "deadline",
});
// later, from the host's own list of evidence
session.controllers.get().highlights?.goTo("price");
session.controllers.get().pages?.goTo?.(2);
```

In the sandboxed frame the highlights are sent with the file, each checked
(a colour that is one, at most `MAX_HIGHLIGHTS` of them and
`MAX_HIGHLIGHT_RECTS` boxes each); the frame reports where they are, and the
labels, colours and quotes the host's store holds are the host's own. A
member of an archive is opened with none.

### The files around a file

```ts
interface FileTree {
  path: string;                       // this file's, "/" separated from the root of the tree
  paths: readonly string[];           // every file of the tree, this one included
  open(path: string, signal: AbortSignal): Promise<FileSource>;
}
```

A format that points at other files finds them in the tree instead of asking
the user for each: a folder the user opened, the files dropped together, the
members of an archive. The demo gives every file of a drop or of a folder a
tree of the others, and an archive gives each member a tree of the other
members. What uses it today:

- **Drawings.** A DWG or DXF's external references are looked for by the path
  the drawing wrote (`.\Plans\title.dwg`, `C:\Projects\title.dwg`, a bare
  name): beside the file, then by the end of the path, down to the name alone,
  the nearest winning; case and accents' form are not told apart. A reference
  found is bound in before the drawing is drawn, and the references it makes
  are looked for in turn (at most 64 files, eight deep). One not found is drawn
  as its path and counted in the warnings, as before.
- **glTF.** The files its buffers and its images name (`"uri": "scene.bin"`,
  or percent-encoded `my%20scene.bin`) are read from the tree the same way, up
  to `maxBufferBytes` in all (1 GiB by default, `0` for no limit). An image
  that is not there leaves its map out, with a warning. The images are then
  held to `maxTextureBytes`, `maxTextureSize` and `maxTextures`
  ([the model options](#plugin-options)).
- **OBJ.** The material libraries it names (`mtllib scene.mtl`, a name as it
  is written, not percent-encoded) are read from the tree, then the images
  those name (`map_Kd wall.png`), up to `maxBufferBytes` in all, the images
  held to the same texture limits. A model is drawn with the `Kd` colour, the
  `map_Kd` image on its `vt` coordinates and the `d` or `Tr` opacity of the
  material its faces use. A library that is not there is the
  `model_library_missing` warning, and the model is drawn in one colour; an
  image that is not there, the `model_textures_unreadable` one.
- **3MF.** Its textures are parts of the package, read from it and held to the
  same limits (`maxBufferBytes` for the parts, inflated).
- **Split archives.** A part of a split archive, with the rest in the same
  folder of the tree, opens as the one archive: `big.7z.001` with `.002`...,
  `x.part1.rar` or `x.rar` with `x.r00`..., `x.z01` with `x.zip`. A set with a
  part missing is not joined.

`resolveInTree(tree, reference, extensions?)` is the lookup, for a plugin of
your own. In the sandboxed frame, `open` is answered by the host over the
port, for the paths it listed ([security](/viewer/security/#the-messages)).

A type of `""`, `application/octet-stream` or `binary/octet-stream` is
unknown, and the extension decides. A container type yields to the
extension for the formats that are containers (a `.docx` sent as
`application/zip` is Word, not an archive). A `link` has no bytes and
detects as `null`.

`source: null` shows `placeholder` instead of a surface: `"pending"` while
the bytes are on their way, `"unavailable"` when they will not come (offline,
not downloaded).

## Sessions

```ts
const session = viewer.mount(element, file);
const stop = session.status.subscribe((s) => {
  if (s.phase === "error") showDownloadInstead(s.error.code);
});
// the element changed size without the window doing so:
session.resize();
// another file, or the viewer closes: frees workers, WebGL contexts, bitmaps, object URLs
session.destroy();
```

| Member | |
|---|---|
| `file`, `format` | The file, and the format detected for it (`null`: no plugin claims it; the status is then an error). |
| `status` | `Store<Status>`. |
| `controllers` | `Store<Controllers>`: what the engine lets a UI do, published as soon as it can. |
| `replace(file)` | Another document under the same id (see below). |
| `resize()` | Tell the engine its container changed size. The React UI does it with a `ResizeObserver`. |
| `destroy()` | End the session: the fetch is aborted, and the engine frees what it holds, an archive's open member included. |

A store has `get()` and `subscribe(listener)`, which calls `listener` on
each change (not with the current value) and returns the function that
unsubscribes.

### Replacing the document

A host that draws the same document again after something changed (a report's
preview, a plan with a new mark) does not want to lose the zoom and the place
the reader was at. `session.replace(file)` shows `file`, the same id with
other bytes, in place of the current document, and resolves `true` when it
did. PDFs and images keep their zoom and position (an image of another shape
is fitted), in the page and in the sandboxed frame alike; the old document
stays on screen until the new one is shown, and if the new one cannot be read
the old one stays, under an error status, until a replacement is shown. `false` means this session cannot
(another format, a plugin of the host without `replace`, a frame that has not
started yet, a file delivered another way than the first, say an image given
by URL after one given as bytes) and changed nothing: mount a new session, as
for a new file. In a frame, one replacement is with the frame at a time:
call it again before it resolves and the earlier call resolves `true` without
having been shown. A frame keeps its realm across a replacement; a host that
needs each file isolated from the others mounts a new session for it
([Security](/viewer/security/#what-makes-it-hold)).

The React UI does it for you: give `ViewerBody` the same `file.id` with a
different `source` and the document is replaced in place, or the session
started over where it cannot be. Compare sources, not objects: an address
(`{ url }`) the same as before is not a new source, whatever object holds it,
but `{ bytes }` and `{ blob }` are compared by identity, so keep one object
for the same bytes.

### Status

```ts
type Status =
  | { phase: "loading"; progress?: number; label?: string; step?: LoadStep }
  | { phase: "converting"; progress?: number; label?: string; step?: LoadStep }   // a step after the fetch that reports its progress
  | { phase: "ready"; partial?: boolean }        // partial: something drew, then the engine failed
  | { phase: "empty" }                           // parsed, nothing to draw
  | { phase: "password"; wrong?: boolean; reply?: (password: string) => void }  // an encrypted PDF, DOCX, XLSX or PPTX
  | { phase: "error"; error: { code: "pdf" | "image" | "image_no_preview" | "drawing" | "drawing_version" | "office" | "needs_converter" | "media" | "model" | "archive" | "text" | "text_binary" | "pdf_engine" | "damaged" | "wrong_type" | "too_large" | "too_compressed" | "too_many_entries" | "file" | (string & {}); message?: string; cause?: unknown } };
```

`step` says what a load is doing, for a progress display, and `progress`
(0 to 1) how much of that step is done, where it is counted:

| Step | What | Counted |
|---|---|---|
| `file` | the file's bytes arrive (every format, while its plugin says nothing more precise) | bytes, when the size is known |
| `engine` | an [external converter](/viewer/integration/#the-external-converter)'s code and data arrive, the first time (its `download` stage) | bytes, when the converter knows the total |
| `start` | the external converter starts (its `start` stage) | no |
| `read` | the document is read: by the PDF or model reader, or by the external converter (its `load` stage) | what the converter reports, `done` of `total` |
| `convert` | it is converted to what is shown: by the package's converters (no count) or by the external converter (its `export` stage) | what the external converter reports, `done` of `total` |
| `render` | what is shown is drawn: a converted file's PDF, XLSX, PPTX or DOCX, a model's scene | no |

A plugin goes through the steps it has, in this order: a PDF or a drawing
reads, a model reads then renders, a file the package converts (an XLS, a
PPT, a DOC...) converts then renders, and a file an external converter takes
goes through all of them (`engine` only the first time). The default status overlay words each step and
draws a bar when `progress` is given; a host that draws its own reads
`status.step` and `status.progress`, through the sandboxed frame too.

`label` and `message` are for a plugin of the host: text worded for the user
in the host's language, shown by the default status overlay instead of the
stock message of the phase or of `code`. A photo being decoded is then not
"preparing the model". A plugin of the host may also use a code of its own
(`heic`): the message is looked up as `error_heic` in the host's `translate`
like the built-in ones, and the generic `error_file` shows where the table has
none. The sandboxed frame does not carry labels, messages or codes of its own
(its plugins are the package's own).

`drawing_version`: a DWG of a release the engine does not read (before
AutoCAD 2.1), said as such rather than as a drawing that would not parse.
`image_no_preview`: a camera RAW file that embeds no preview and whose sensor
data is not one of the layouts that are developed (see `image()`).
`office`: a converted Office file that could not be converted or shown. Its
`cause` says why: a `SheetConversionError`, `SlideConversionError` or
`DocConversionError` (`format`, and `kind`: `"not-format"`, `"encrypted"`,
`"unsupported"`, `"too-large"`, `"malformed"`, `"timeout"` or `"crashed"`) from
the package's converters, or an `ExternalConversionError` (`kind` `"failed"` or
`"timeout"`) from an external one.
`needs_converter`: a format only an external converter reads, and none is set;
the `cause` is a `NeedsConverterError` (`kind` `"needs-converter"`, `format` the
viewer's name for the file).
`damaged` and `wrong_type`: a file of a format whose package or signature
exav's readers check (PDF, DOCX, XLSX, PPTX, ODT, ODS, ODP) that failed to open.
`damaged`: its ZIP package has no readable directory (`invalid-package`) or
lacks a part the format requires (`missing-part`: `[Content_Types].xml` and the
main part for Office Open XML, `content.xml` for OpenDocument). `wrong_type`:
its first bytes are not those of the format (`signature-mismatch`): a text file
named `.docx`. They replace the format's code only, and only after the file
failed; the `cause` is the failure. A DOCX, XLSX or PPTX that starts as a ZIP
and has no directory at all (a download cut short) is `damaged` too; bytes
after the end record are not that, the engine judges them. A file that is sound as far as they look,
or that they do not check (`not-inspected`), keeps the format's code. The end
of a file given by an address is asked for with a suffix range request; an
address given with a `format` is not asked for anything.
`too_large`, `too_compressed` and `too_many_entries`: a ZIP-based Office file or
an archive refused before it was opened, because its directory goes past
`maxExtractedBytes`, `maxCompressionRatio` or `maxMembers` (see above). The
`cause` is an `Error` with exav-unpack's reason.

`errorCode(format)` gives the code a format's errors carry.

### Controllers

Each is present when the format has it. All are stores.

| Controller | Formats | What it holds, what it does |
|---|---|---|
| `pages` | PDF, Word (pages), PowerPoint (slides) | `{ unit, current, total, more?, label?, notes? }`; `goTo(page)`, and `next()`, `prev()` for slides. `more`: more pages than `total` are on their way (the first pages of a long Word file, shown before the rest). `notes`: the current slide's speaker notes. A PDF that numbers its pages itself has `label`, the current page's ("iv", "A-3"), and `goToLabel(text)`, which goes to the page labelled `text`, else to the page of that number, and returns (a promise of) `false` when there is none. The default UI has a box for it on every PDF of two pages or more |
| `zoom` | PDF, images, drawings, Word, Excel, CSV | `{ scale, min, max }`, where `scale` is 1 at the fitted view (a page to the width, a sheet at 100 %, an image or drawing whole) and more or less when zoomed in or out, so a button back to it is wanted when it is not 1; `setScale(scale, anchor?)`, `fit()` |
| `sheets` | Excel, CSV | `{ items: { index, name, hidden?, color? }[], current, selected? }`; `select(index)`. The engine draws no tabs: the UI does (the default UI below the sheet). `hidden`: the file hides the sheet; `color`: its tab's, `#rrggbb`. `selected` is the selection: `{ range, text, formula?, copies }`, `range` as a spreadsheet writes it (`B2`, `B2:D9`, `B:D`), `text` and `formula` (without its `=`) the first cell's, whole (at most 32,767 characters through the sandboxed frame), and `copies` false when the cells are too many to copy (over 100,000) |
| `pictures` | every format that draws something (not text or archives) | `{ count, space, paper?, printed? }`; `raster(page, options)`, `toBlob(page, options)` and `render(page, longEdge)`: a page drawn again at the size and region asked for, as an `ImageBitmap` or an image file ([Pictures of pages](#pictures-of-pages), below). In the sandboxed frame, the picture is pixels sent out of it, checked for their size |
| `viewport` | the same | what the session shows now, as a region of one page, in the coordinates of `pictures.space`: `{ space, page, layout?, region }`, or `null` while nothing is drawn. Read-only, and worked out only while it is followed or read ([below](#pictures-of-pages)) |
| `media` | video, audio | `{ kind, paused, ended, currentTime, duration, buffered, volume, muted, rate, waiting, blocked }`; `play()`, `pause()`, `seek(seconds)`, `setVolume(v)`, `setMuted(m)`, `setRate(r)`, for a host drawing its own player (`video({ controls: "none" })`). `blocked`: the browser refused to start without a click on the player itself |
| `drag` | PDF, Word | what a mouse drag does: `{ mode: "pan" \| "select", available }`; `choose(mode)`. `available` is true once the page is larger than the viewer, which is when the choice matters; below that a drag always selects text. Hand ("pan") is the default |
| `outline` | PDF, Word | the document's own outline, flattened: `{ title, page, depth, offset }`; `goTo(entry)` |
| `highlights` | PDF, Word, PowerPoint, text | the file's [highlights](#highlights) as found: `{ items: { id, state, page, rects, color?, label?, text? }[], current }`; `set(list)`, `goTo(id)` |
| `layers` | DWG, DXF (layers), IFC (categories), STEP (parts, by their path in the assembly), PDF | `{ kind, items: { id, name, color, visible, level?, locked?, heading? }[] }`; `setVisible(id, visible)`, `setAll(visible)`. A PDF's come in the file's own order with its headings (`heading`) and nesting (`level`), no colour (`color` is `""`), those it locks (`locked`), and exclusive sets: switching one of a set on switches the others off. A switch draws the page again, and the text, the links, the comments and the find follow it |
| `storeys` | IFC (a model with two or more building storeys that hold something) | `{ items: { id, name, elevation, visible }[] }`, highest first (`elevation` in metres, or `null`); `setVisible(id, visible)`, `setAll(visible)`. A hidden storey's elements, outlines included, are not drawn, not picked, and not in pictures; the default UI lists them above the categories |
| `layouts` | DWG, DXF | model space and each paper layout; `select(id)`, `""` being model space |
| `ground` | DWG, DXF, IFC, STEP | `"light"` or `"dark"`; `set(ground)`, which never fetches the file again and keeps hidden layers hidden |
| `selection` | IFC, STEP (`name` and `category` only) | the element last tapped: `{ name, category, storey?, globalId?, details? }`; `details` is `"waiting"` while the engine reads it, `"unavailable"` when it could not, or `{ type, materials, sets: { name, quantities, fromType, items: { name, value, unit }[] }[], truncated }`, every string the file's own text (`truncated`: past `maxPropertyBytes`, the lists are cut) |
| `info` | STL, OBJ, PLY, glTF, 3MF | `{ triangles, points?, sizeX, sizeY, sizeZ, unit?, figures?, noArea?, vertices?, shells?, area?, volume?, openEdges?, nonManifoldEdges?, flippedEdges?, partial? }`: the part's size at once, and its figures once they are made (`figures`: 0 while the engine measures, 1 when they are in, -1 when they could not be made), in the file's units (STL millimetres by the slicers' convention, glTF metres, OBJ and PLY none, 3MF the one it states, `unit` giving its size in metres); `triangles` are those drawn; `points` is the count of a point cloud (a PLY file without faces: `triangles` is 0, there are no figures, and the points count against `maxPoints`, not `maxTriangles`); `noArea` those of the file that have no area, not drawn, which the figures count (one closes an edge that a single drawn triangle has, as some writers leave such cracks); `volume` only when the surface is closed; `partial` is 1 when the file holds more triangles than `maxTriangles` and the figures are those of what was read |
| `find` | DWG, DXF, PDF, Word, PowerPoint, spreadsheets (the cells' displayed text) | `{ query, count, current, capped, searching? }`; `setQuery(query)` (empty: clears and stops), `next()`, `prev()`. In a drawing, its text in every font on the layers that are shown; case, accents, spaces and punctuation do not count. In a PDF, the text of its pages, read from the one in view outwards while `searching` is true and `count` grows; case and accents do not count, and a phrase is found over a line end or a hyphen there. The view goes to the match and boxes mark it. `capped`: there were more than `maxFindHits` |
| `comments` | PDF; Word, when the file has comments | the document's comments: of a PDF, its sticky notes and the text of its highlights and other markups: `{ items: { id, page, type, author, date, text, file?, resolved?, area, replies }[], open, reading, capped, ask?, asked? }`; `open(id)` goes to a comment and opens its box, `open(null)` closes it. The pages are read only while the store is followed. Of a file read from the web in parts, nothing is read for the list until `read()`: `ask` says it waits for that, `asked` that it was called. The icons on the pages show without it. `resolved`: marked as resolved in a Word file, which the list and the box say. `area` is in fractions of the page; `file` names an attached file, which `attachments` opens; `capped`: there were more than `maxComments`. On the page a comment opens on a click or a tap, or Enter once tabbed to, and Escape or a press elsewhere closes it. `known` is true for a Word file: its pages show where the comments are only while the store is followed. `comments: false` in `pdf()` or `docx()` leaves all of it out |
| `attachments` | PDF | the files inside the document, those of its list and those of its pages' attachment annotations: `{ items: { id, name, size? }[], capped, opening, failed }`; `open(id)` shows one in place of the pages, through the `archive` controller (`of: "pdf"`), where the viewer opens its format, and `save(id)` downloads it. Nothing is read or opened before it is asked for. `size` is what the file declares. The annotations' files of every page are listed at once; for a file read in parts, as their pages are shown. `capped`: there are more than `maxAttachments`. `failed`: `{ id, key }`, a message key. `attachments: false` in `pdf()` leaves all of it out |
| `image` | images | the image surface: transforms, and layers to draw on |
| `archive` | archives, invoices | the members; `open(index)`, `back()`, and `opened`: the member's own session. An invoice has it only while one of its attached files is open, with `of: "invoice"`; `back()` returns to the invoice |
| `warnings` | DWG, DXF, IFC, STEP, STL, OBJ, PLY, glTF, 3MF, PDF ([its keys](#the-pdf-engine)), Word, PowerPoint, Excel, CSV (`pdf_content_missing`: the pages, slides or sheets with parts not drawn; `office_more_failed`: only the first pages of a Word file could be shown) | what the picture lacks, as message keys and counts, with `names` when there is something to name: for a drawing, its external references, which are not drawn (`external_references`, the files they name), entities of a kind not drawn (`unknown_entities`, their types), its thumbnail shown because nothing in it is drawn (`preview_shown`), the entities left out past `maxPrimitives` (`scene_truncated`) and custom objects saved without their graphics (`proxy_without_graphics`); for a model, the elements left out past `maxTriangles` (`model_truncated`, STL: `model_partial`), STEP and IFC faces too intricate to draw exactly (`model_inexact_faces`), geometry of a kind not drawn (`model_unsupported`), a STEP file's dimensions, tolerances and notes, not shown (`model_annotations`), a damaged file (`model_damaged`), 3MF objects of type `other` that a component names, not drawn (`model_other_objects`), a point cloud cut at `maxPoints` (`model_partial`), the textures of a glTF, OBJ or 3MF scaled down to `maxTextureSize` (`model_textures_scaled`), left out for `maxTextureBytes` (`model_textures_bytes`) or `maxTextures` (`model_textures_count`), or that could not be read or decoded (`model_textures_unreadable`), and the material libraries of an OBJ that were not found (`model_library_missing`); in the sandboxed frame, any format: a file to be read by ranges that the server sent whole (`source_read_whole`) |

An archive's member is a session like any other, in `archive.opened.session`:
its status and controllers are followed the same way, an archive inside it
included.

### Keyboard

In the default UI, Ctrl+F (Cmd+F on a Mac) with the focus in the viewer (in a
`ViewerDialog`, anywhere in it) opens the find of a file that has one (a
`find` controller: PDF, drawings, Word, PowerPoint and spreadsheets): the
panel unfolds and its box takes the focus, its text selected. With the focus
already in the box, or anywhere else in the page, the key is the browser's. A
sandboxed frame hands it to the page the same way. `findKey={false}` on
`ViewerBody` or `ViewerDialog` leaves it to the browser. F3 and Shift+F3 are
never taken.

The model, IFC, STEP and drawing canvases take the focus (Tab, or a click) and have
an accessible name, the file's name and format. Models: the arrow keys turn
the view, Shift and an arrow move it, `+` and `-` zoom, `0` goes back to the
opening view. Drawings: the arrow keys move the view, `+` and `-` zoom, `0`
fits the drawing. A key the canvas takes is not passed on: a `ViewerDialog`
does not turn the page on it, and the sandboxed frame does not hand it back to
the host. Under `prefers-reduced-motion` a model's view stops as soon as the
pointer is let go.

The page can take Left and Right instead, to go to the previous and next file
of a `ViewerDialog`: `arrowKeys: "vertical"` in the options of `dwg()`,
`dxf()`, `ifc()`, `step()`, `stl()` and the other model plugins (in `options.cad`,
`options.ifc`, `options.step` and `options.model` of a sandbox) makes the canvas keep Up and
Down only, and the dialog's `arrows="dialog"` makes it take Left and Right
whatever has the focus (in the page; not in a frame). Shift and an arrow, `+`,
`-` and `0` stay with the canvas. See [`ViewerDialog`](/viewer/react/#viewerdialog).

`keyboard: false` (same plugins, same `options.cad`, `options.ifc`, `options.step`
and `options.model`) makes a canvas take no key at all, so that a host keeps its
own `+`, `-` and `0`. It is then no tab stop either: a canvas that takes no key
would only hold the focus for nothing, and a keyboard user would meet a stop
that does nothing. It keeps its name and its role as a picture, and the
pointer and the wheel work as before. A host can still give it a `tabindex`;
it takes no key even then. In a sandboxed frame the keys that come out are the ones
of `keys` (the arrows, Page Up and Down, Home, End, Escape), so `+`, `-` and
`0` are a host's to take in the page, not in a frame.

### Wheel

A plain wheel or two-finger scroll zooms an image, a model, an IFC model or a
drawing about the pointer, and the page does not scroll. The `wheel` option of
`image()`, `dwg()`, `dxf()`, `ifc()`, `step()`, `stl()` and the other model plugins (in
`options.image`, `options.cad`, `options.ifc`, `options.step` and `options.model` of a sandbox)
takes one word:

- `"zoom"`, the default: zooms, and the page does not scroll.
- `"pan"`: moves the view, as a document reader scrolls.
- `"page"`: does nothing with it, and does not stop it, so that the page (the
  host's, when the canvas is in a frame) scrolls and its own wheel listeners
  hear it.

Ctrl or ⌘ with the wheel, a trackpad pinch in Chrome and Firefox, and Safari's
pinch gesture zoom with every value. The `wheelStep` of images has no
counterpart for the drawings and models: a canvas zooms in proportion to the
wheel's movement.

## Plugin options

A time limit (`timeoutMs`) is in milliseconds, and `0` is no time limit, for
every format that has one.

| Plugin | Options |
|---|---|
| `pdf()` | `fonts` (see [Fonts a PDF does not hold](#fonts-a-pdf-does-not-hold)), `minZoom`, `maxZoom` (multiples of the page fitted to the width, default 0.25, which shows a whole page on any screen, and 6), `drag` (what a mouse drag does on a page larger than the viewer: `"pan"`, the default, or `"select"`; the user can switch, see the `drag` controller), `prerenderMargin`, `pageMaxPixels`, `detailMaxPixels`, `outlineMaxDepth`, `outlineMaxEntries`, `maxFindHits` ([find](#controllers): default 10,000, `0` for no limit), `comments` (whether they are [shown and listed](#controllers), default true), `maxComments` (the most comments and replies listed, and controls that open one on a page: default 10,000, `0` for no limit), `maxKeptPictureBytes` (the most memory, per document, for decoded pictures kept so that a zoom does not decode them again, default 512 MiB, `0` keeps none), `attachments` (the files inside the document, listed in the side panel, default true: see the `attachments` [controller](#controllers)), `maxAttachments` (the most files listed, default 1,000, `0` for no limit), `maxAttachmentBytes` (the most bytes of one that is shown or saved, default 512 MiB, `0` for no limit; the engine never decodes more than its 512 MiB bound on a stream). A link of the document to another page or a named action (next, previous, first, last page) is followed, an address is opened (`http:`, `https:` or `mailto:`); any other action does nothing |
| `image()` | `wasmDecoders` (default false: the plugin then claims only the formats current browsers draw, PNG, JPEG, WebP, GIF, AVIF (Safari 16.4 or later) and SVG; true adds what exav-render decodes in WebAssembly, TIFF, BMP, ICO, PNM, QOI, DDS, Farbfeld, Radiance HDR, JPEG 2000, JBIG2 and JPEG XL, and camera RAW files, shown by the largest preview they embed that fits `maxDecodeBytes`, or developed from the sensor data at half size when that preview is a thumbnail (DNG, CR2, MRW, ORF, NEF and RAF of uncompressed samples), in a file of its own and as the members an archive opens), `maxDecodeBytes` (default 256 MiB), `overlay(file)` and `detail(file)` (below), `onTap(file, point, context)`, `minScale`, `maxScale`, `wheelStep`, `wheel` (what a plain wheel or two-finger scroll does: `"zoom"` about the pointer, the default, `"pan"` the sheet, as a document reader scrolls, or `"page"`, which leaves it to the page; see [Wheel](#wheel). Ctrl or ⌘ with the wheel, a trackpad pinch, zooms with all three, a mouse notch by a step of about 35%), `detailDelayMs` (how long the view stays still before `detail` is redrawn, default 150), `detailMargin` (pixels drawn sharp beyond each edge, default 64), `tapSlop`, `crossOrigin` (the `<img>`'s, default `"anonymous"` so that pixels can be read back; `null` shows an image from a server without CORS, unreadable) |
| `dwg()`, `dxf()` | `arrowKeys` (the arrows a focused drawing takes: `"all"`, the default, or `"vertical"`, Up and Down only, which leaves Left and Right to the page; see [Keyboard](#keyboard)), `keyboard` (default true; `false`: the drawing takes no key and is no tab stop), `wheel` (what a plain wheel does: `"zoom"`, the default, `"pan"`, or `"page"`, which leaves it to the page; see [Wheel](#wheel)), `ground`, `colors` (`{ light, dark }`), `lineweights` (`"drawing"`, the default, as the drawing's `$LWDISPLAY` says; `"always"`; `"never"`, every line a pixel), `monochrome` (everything in ink, as monochrome.ctb plots; default false), `fontsUrl` (a directory serving the bundled fonts, for a host that publishes them itself; on another origin, the page's `connect-src` has to name it), `timeoutMs` (default 120,000: past it the engine is stopped and the file reported unreadable), `maxPrimitives` (default 8,000,000 strokes and fill vertices per layout, up to 256 MB of buffers: past it the rest of the drawing is left out, with a warning), `maxDecompressedBytes` (default 512 MiB: what the compressed sections of a 2004 or later DWG may expand to; past it the file is reported unreadable), `maxEntities` (default 1,000,000, about 512 MiB of the module's memory: past it the rest of the drawing is left out, with a warning), `maxFindHits` (default 10,000: the most hits the text search keeps, then it says there are more; `0` for no limit). While a drawing parses, the thumbnail it was saved with (PNG or BMP), if any, stands in for it |
| `docx()`, `xlsx()`, `pptx()`, `csv()` | `fonts` (as for `pdf()`: where the font packages are served, see [Fonts a PDF does not hold](#fonts-a-pdf-does-not-hold)), `minZoom`, `maxZoom`, `drag`, `prerenderMargin`, `pageMaxPixels`, `detailMaxPixels`, `maxFindHits`, `outlineMaxDepth`, `outlineMaxEntries` (as for `pdf()`), `maxExtractedBytes` (what the document's parts may inflate to in all) and `maxArchiveEntries` (the most entries its ZIP may list), by default the viewer's `maxExtractedBytes` and `maxMembers`, `maxPartBytes` (default 268,435,456, 256 MiB: what one part may inflate to), `maxPages` (default 5,000: the most pages or slides shown), `maxSheetCells` (default 5,000,000: the most cells read of a sheet), for `docx()` `comments` (whether they are [shown and listed](#controllers), default true), `maxComments` (the most comments and replies, default 10,000) and `maxCommentBytes` (the most bytes of their text, default 4 MiB), `timeoutMs` (default 120,000: past it the engine is stopped and the file reported unreadable). `0` turns a limit off. A picture of more than 33,554,432 pixels is drawn from a smaller copy. Each document is read and drawn in a worker |
| `rtf()`, `doc()`, `odt()`, `pages()`, `ppt()`, `odp()`, `keynote()`, `xls()`, `ods()`, `numbers()`, `odg()`, `visio()`, `coreldraw()`, `publisher()`, `pagemaker()`, `freehand()`, `quarkxpress()`, `zonerdraw()`, `wpg()` | `converter` (which goes first, the other taking what it cannot read: by default the package's converters, and for text documents the external one when there is one; `"exav"` or `"external"` for every format, or one per format, `{ doc: "exav", odt: "external" }`), `externalConverter` (a package name that `@exav/viewer/vite` or `exav-viewer-assets` copied, or the URL of an ES module; default none, see [Integration](/viewer/integration/#the-external-converter)), `timeoutMs` (default 120,000: past it the conversion's worker, or the wait for the external converter, is stopped and the file reported unreadable), `maxMemory` (bytes a conversion may take. The package's converters count their own: 1 GiB by default, at most 1.5 GiB; past it the file is reported unreadable rather than shown with pictures missing. The external converter gets the number as set, and none when it is not). What the bytes are decides within each kind: an RTF saved as .doc is read as RTF, an XLSX named .xls is shown as it is |
| `invoice()` | `maxBytes` (default 33,554,432, 32 MiB: the largest file read as an invoice; a larger one is shown as its XML; `0` for no limit), `maxMemoryBytes` (default 536,870,912, 512 MiB: the most memory the XML tree may take; `0` for no limit), `timeoutMs` (default 30,000; `0` for no limit), `save` (default true: a Save button beside Open on each file packed in the invoice; `false`: none). The same options go through the sandboxed viewer's `options.invoice` |
| `dicom()` | `maxBytes` (default 536,870,912, 512 MiB: the largest file read), `maxInflatedBytes` (default 512 MiB: the most a deflated data set may inflate to), `maxFrameBytes` (default 512 MiB: the most memory one frame may take while it is decoded), `maxElements` (default 2,000,000 data elements, items and fragments), `maxTags` (default 5,000: the most elements listed; the rest are counted), `timeoutMs` (default 30,000, for each request). `0` turns a limit off |
| `video()`, `audio()` | `controls` (`"native"`, the default: the browser's player; `"none"`: no controls in the surface, for a host drawing its own from the `media` controller; a click on a video plays or pauses it). FLAC is claimed with the rest of what browsers play |
| `text()` | `kinds` (which kinds of text it claims, by the names `"plain"` (notes, logs, YAML, TOML, INI, subtitles and source code), `"markdown"`, `"json"`, `"xml"`, `"html"` and `"diff"`; default all: a file of another kind is left to the other plugins or is a download, in an archive too), `extensions` (only the files of those kinds with these extensions, `[".txt", ".md"]`; the name alone decides then, whatever type the file comes with; default every extension of `kinds`). A kind or an extension it does not know throws a `RangeError`. It reads at most 2 MiB and 50,000 lines of a file, and cuts a line at 10,000 characters |
| `ifc()` | `arrowKeys`, `keyboard`, `wheel` (as for drawings), `ground`, `colors`, `highlight`, `timeoutMs` (default 120,000), `maxTriangles` (default 6,000,000, about 330 MB of buffers: past it the remaining elements are left out, with a warning), `maxPropertyBytes` (default 262,144, 256 KiB: the most bytes of names and values the file may say of a tapped element; past it the lists are cut and `truncated` is set; `0` for no limit). The engine that read the file stops once the model is shown; a second one keeps the file, indexed, while the model is open, to answer for each element tapped |
| `step()` | `arrowKeys`, `keyboard`, `wheel` (as for drawings), `ground`, `colors`, `highlight`, `timeoutMs` (default 120,000), `maxTriangles` (default 6,000,000: past it the remaining parts are left out, with a warning), `maxParts` (default 100,000: the most occurrences of parts and assemblies placed, as an assembly can place one many times over; past it the rest is left out, with a warning; `0` for no limit). A gzipped file (`.stpz`) is inflated to at most the viewer's `maxExtractedBytes` |
| `stl()`, `obj()`, `ply()`, `gltf()`, `threemf()` | `arrowKeys`, `keyboard`, `wheel` (as for drawings), `surface` (a colour), `zUp` (default true), `timeoutMs` (default 120,000), `maxTriangles` (default 6,000,000), `maxPoints` (PLY only, default 20,000,000: the most points of a point cloud, which do not count against `maxTriangles`; past it the rest is left out, with the `model_partial` warning; `0` for no limit), `maxBufferBytes` (glTF, OBJ and 3MF, default 1,073,741,824, 1 GiB: the most bytes the files a model reads besides its own may come to: the buffer and image files of a `.gltf`, the material libraries and images of an OBJ, the texture parts of a 3MF; past it a glTF mesh that needs the rest is refused and a map whose image is missing is drawn without it; `0` for no limit), `maxTextureBytes` (glTF, OBJ and 3MF, default 268,435,456, 256 MiB: the decoded RGBA, four bytes a pixel, of all the model's textures, after scaling; checked from each image's header before the browser decodes anything: an image that would take more than this alone, as it is, is not decoded, and the ones that would take the total past it are left out, those that colour the surface first; they are drawn without the map, with the `model_textures_bytes` warning; `0` for no limit), `maxTextureSize` (glTF, OBJ and 3MF, default 8,192: the longest side, in pixels, of a decoded texture; a larger one is scaled down as it is decoded, not refused, with the `model_textures_scaled` warning; `0` for no limit), `maxTextures` (glTF, OBJ and 3MF, default 512: the most images of a model; the rest are left out, with the `model_textures_count` warning; `0` for no limit). The same options go through the sandboxed viewer's `options.model` |
| `archive()` | `maxExtractedBytes` (512 MiB), `maxMembers` (20000), the defaults of the viewer's limits on a ZIP's directory, so that a ZIP the detection lets through is listed; both below the scanner's (1 GiB, 100000), as a browser tab has less memory than a server |

### Drawing over an image

`image({ overlay })` gives, per file, something drawn on the image surface:
annotations, markers, a crop frame. The surface has a `pageLayer` laid out in
the image's own pixels, which pans and zooms with it, and an untransformed
`screenLayer` for controls, with `toPage(clientX, clientY)` and
`toScreen(fx, fy)` to convert between them in fractions of the page.
`reactOverlay` from `@exav/viewer/react` writes one in React. It renders
again on every change of the view, so on every frame of a pan: memoise what
is costly to build (the SVG of a few hundred marks, say) on what it depends
on, which is the document and the page size, not the view.

The surface captures the pointer on `pointerdown`, so a button in the
`screenLayer` never gets its `click`. A tap is reported to `onTap` instead,
in fractions of the page (`point`) and in container pixels
(`context.screen`). To find the marker under it, give the markers (anything
with `x` and `y` in page fractions) to `surface.pick(markers, context.screen,
radius?)`, which returns the nearest one within `radius` pixels (default 22),
or `null`.

`image({ detail })` redraws the visible part sharper than the raster: a
plan whose vector original the host can render, say. It is called with the
region and the device width of the whole page, and returns a bitmap.

### The PDF engine

PDF pages are drawn by exav's engine: the package's own WebAssembly module, one
worker a document.

- A file the engine cannot read in parts, because it is damaged or laid out in
  a way that needs all of it, is downloaded whole and said so
  (`warning_source_not_in_parts`).
- What a page holds and the module does not draw is said by a warning
  (`warning_pdf_*`): a page the file lists and that is damaged beyond reading
   (`pdf_page_lost`, shown blank, its number in `names`), a picture over the
   pixel limit, a missing font, a page
  over the time limit. One picture, decoded, may take up to 512 MiB.
- Without WebAssembly or its SIMD (Safari before 16.4), or when the module does
  not load, the status is the error `pdf_engine`.

The engine also gives the `find` controller: a find box in the default UI's
side panel, above the sections. Folding the panel ends the search.

The same panel lists the document's comments (the [`comments`](#controllers)
controller): at once for a file held whole, and behind a "Show comments" button
for one read from the web in parts, where listing them downloads more of the file.

The same panel lists the document's [layers](#controllers). In a tagged PDF,
the text a screen reader reads carries the file's structure: headings with
their level, paragraphs, lists, tables, figures with their alternative text,
the languages, and the file's reading order. Text the structure does not name
is read after it. A file without structure is read line by line.

`createPdfRasterizer()` renders pages the same way, and takes `fonts` too. It
refuses an encrypted document.

#### Passwords

An encrypted PDF, DOCX, XLSX or PPTX is in the status `password` until it gets the right one
(`wrong`: the last one given did not open it). The default UI asks over the
view; a UI of its own calls `reply(password)`. In the sandboxed frame the
question is asked inside the frame and the host's status has no `reply`: the
password never reaches the host. Its words are in `options.locale`, else the
browser's language (`SandboxedViewerProvider` passes its `locale`). The viewer
keeps no copy of the password, so a PDF that needed
one is not opened again after its worker fails: the status is the error `pdf`.

#### Page labels

Where a PDF numbers its pages itself, the default UI shows a box with the
label and the place ("iv, 4 of 210") that takes either.

#### Fonts a PDF does not hold

A PDF may name a font and leave it out. The engine then draws with:

- the substitutes of the 14 standard fonts (Helvetica, Times, Courier and the
  like; `wasm/Foxit*.pfb` in the package), which also stand in for another font
  left out, fetched when a page needs one;
- the Latin, Greek and Cyrillic fonts of the package (Arimo, Tinos, Cousine),
  fetched when a page needs one;
- two packages (version 0.1, numbered apart from the viewer), which the viewer
  does not install: `@exav/fonts` (about 3 MB) for Calibri and Cambria (Exav
  Sans C, which is Carlito renamed, and Caladea, which have their widths), other
  scripts, symbols, mathematics and emoji (in one colour), and
  `@exav/fonts-cjk` (about 41 MB) for Chinese, Japanese and Korean.

Install the first, or both, and serve their folders:

```sh
npm install @exav/fonts
cp -r node_modules/@exav/fonts public/fonts
# and for Chinese, Japanese and Korean
npm install @exav/fonts-cjk
cp -r node_modules/@exav/fonts-cjk public/fonts-cjk
```

```ts
pdf({ fonts: { url: "/fonts/" } }); // the first alone
pdf({ fonts: { url: ["/fonts/", "/fonts-cjk/"] } }); // both
```

The `fonts.json` of each folder is read when a page first lacks a character. It
says which files the folder has, so a file is asked of that folder alone, and it
gives the `sha256` each file is checked against. The Office plugins take the
same `fonts` option, and `exav-render` draws with the same files.

Nothing is fetched for a page that lacks no character. A page is shown at once,
without the text whose file has not come, and drawn again when it has. A page
still waiting after half a second says so in its corner (a status, the string
`pdf_font_loading`) until its text is drawn. A file has `fonts.timeoutMs`
milliseconds to come (default 30,000, `0` for no time limit). When it cannot be
had, or not in that time, its text may stay out, with the warning
`pdf_font_missing`. A
character none of these fonts has is drawn with the device's own font, so a page
can look different on two devices. It is an empty box, with the warning
`pdf_font_missing`, where the device has none either, for characters of private
use, and where the browser gives no canvas in a worker.

A PDF may also name one of the predefined CMaps of Chinese, Japanese and Korean
text. They are one file of the package, `wasm/cmaps.brotli`, fetched in the
same way when a page first names one and checked against its SHA-256. When it
cannot be had, that text is neither drawn nor read, and the page warns
`pdf_font_missing`. With `fonts.latinUrl`, the CMaps and the substitutes of the
standard fonts are read from that folder: copy them there with the Latin fonts.

In the sandboxed frame, `options.pdf.fonts` takes `timeoutMs` and `url`: one
address or a list of at most 16, each absolute or relative to the frame's page
and served with `Access-Control-Allow-Origin` (the frame's origin is opaque).
The frame's policy allows its own origin and `origins.connect`.

### Printing

The sandboxed frame cannot open the print dialog, and a browser cannot print
a TIFF or a JPEG 2000 from its URL. `printPictures(pictures, options?)` from
`@exav/viewer` draws the pages through a session's `pictures` controller,
then prints them from a hidden frame of the page, built element by element:

```ts
const pictures = session.controllers.get().pictures;
if (pictures) await printPictures(pictures, { longEdge: 2480, onProgress: (done, total) => {} });
```

`pages` picks some pages, `signal` stops it. It resolves `false` when
nothing was printed. The page's policy must allow `blob:` images.

A PDF, a Word document and a presentation are printed
on paper of each page's own size (`PicturesState.paper`, in points). Of a
workbook the sheet shown is printed, on the pages its own settings make:
`printPictures` calls `pictures.forPrint()`, which fills `printed` with their
sizes, and `raster(page, { use: "print" })` then draws those pages. All at `dpi` dots an inch (default 300), drawn
in strips of at most 16 megapixels, one page at a time. A page of more than
`maxPagePixels` (default 140,000,000, an A0 sheet at 300 dpi; `0` for no
limit) is drawn at fewer dots. Annotations and layers are printed as the file
means them for paper: a layer whose print state is the same as its screen
state follows what was switched on screen. `longEdge` is for the other pages.

### Pictures of pages

Every format that draws something can be exported as a picture through
`controllers.pictures` (text and archive views have none). A picture is drawn
again from the document's own data (vectors, geometry, text) at the size
asked for, never read off the screen, so it is sharp at any zoom.

```ts
const pictures = session.controllers.get().pictures;
if (pictures) {
  // A page, as an ImageBitmap the caller owns and closes:
  const { bitmap, region, width, height } = await pictures.raster(1, { longEdge: 2000 });
  // What the user sees now, as an image file the host can save:
  const { blob } = await pictures.toBlob(1, { width: 1200, height: 800, region: "current", type: "jpeg", quality: 0.9 });
}
```

`pictures.get()` is `{ count, space, paper? }`: the number of pages, the
coordinates a `region` is written in and, for a PDF, a Word file or a
presentation, each page's width and height in points. A page is 1-based: a PDF or Word page, a
PowerPoint slide, a spreadsheet's sheet, 1 for an image or a model, a CAD
layout in the order of the `layouts` controller (model space first), 1 for a
video (the frame being shown).

| `RasterOptions` | |
|---|---|
| `longEdge`, or `width` and/or `height` | The size, in pixels. `longEdge` is held to the limits; a `width` and a `height` past them are refused (`"too-large"`). One of `width` and `height` alone takes the other from the region's shape. The limits are `MAX_PICTURE_EDGE` (16,384 a side) and `MAX_PICTURE_PIXELS` (64 Mi pixels in all), the same for a host in the page and in the sandboxed frame |
| `region` | What to draw, in the coordinates of `space` (below), or `"current"`: what `controllers.viewport` holds. Default: the whole page, the drawing's extents, the model framed as the viewer first frames it |
| `layout` | CAD: the layout (its `layouts` id) the region is in |
| `fit` | When the picture's shape is not the region's: `"contain"` (default) widens the region to the picture's shape so that all of it is drawn; `"cover"` narrows it so that the picture is filled. The picture is never stretched |
| `lineweight` | CAD: `"screen"` (default) draws lines as many pixels wide as the viewer does at its own zoom; `"scaled"` scales them with the picture, as if the viewer's zoom were raised to the picture's size |
| `background` | A CSS colour (hex or a colour function) or `"transparent"`. Default: white for a document, transparent for an image, the viewer's ground for a drawing or a model. A format that cannot draw on transparency rejects it (`"unsupported"`) |
| `use` | `"screen"` (default) or `"print"`: a PDF then shows the annotations and layers meant for paper |
| `signal` | An `AbortSignal`: the promise rejects with `"aborted"`, and the work and its memory are released |

`raster` resolves to the bitmap, its `width` and `height`, the `page`, the
`layout` for CAD, the `space` and the **`region` actually drawn**, after
`fit`, in the same coordinates as the one asked for, so that a caller can map
pixels back to the document. `toBlob` takes the same options and `type`
(`"png"`, the default, `"jpeg"` or `"webp"`) and `quality` (0 to 1), and resolves
to the same fields with a `blob` instead of the bitmap. The encoding is done
by the page that owns the session, from pixels: in the sandboxed frame the
document's code never writes the file, nor touches the host's canvases.
JPEG has no transparency: it is drawn on `background`, or white. A browser
without an encoder for a type (Safari has none for WebP) rejects with
`"unsupported"` instead of handing back a PNG. `render(page, longEdge)`,
which `printPictures` uses, is `raster` with a longest side, null where `raster`
would reject.

| `space` | Formats | A `region` is |
|---|---|---|
| `"page"` | PDF, Word, PowerPoint, spreadsheets, the converted office formats | `{ x, y, width, height }`, fractions of the page (0 to 1), origin at the top left. It may reach past the page: the background shows there |
| `"pixels"` | images | `{ x, y, width, height }`, pixels of the source image, origin at the top left |
| `"drawing"` | DWG, DXF | `{ x, y, width, height }` in drawing units, y up, of the layout named by `layout` (model space, or a paper layout in paper units) |
| `"camera"` | IFC, STEP, STL, OBJ, PLY, glTF, 3MF | `{ position, target, up?, projection, aspect }`: a perspective (vertical `fov`, in degrees) or orthographic (`height`) camera, in the model's world coordinates; `aspect` is the width over the height it was framed for, which `fit` keeps |
| `"frame"` | video | none: the frame being shown |

A failed picture rejects with a `RasterError` (exported by `@exav/viewer`),
whose `code` is `"unsupported"` (the format cannot draw it), `"too-large"`
(past the limits, or more than the device can hold), `"aborted"`, `"invalid"`
(a size, region or page that is none) or `"failed"`.

`controllers.viewport` is the part of the document in view, in the same
coordinates: `{ space, page, layout?, region }`, updated as the user pans,
zooms or orbits, and `null` while nothing is drawn. It is read-only. Read it,
change the region, and give it back as `region` to draw something near what
the user sees; `region: "current"` draws exactly that.

A session that never uses the viewport pays nothing for it. For the formats
where working it out costs (PDF and Word: boxes to measure), it is worked
out while the store has a listener, and once for each `get()` without one.
For the others it is read off the view's own state, a few arithmetic
operations, and kept up to date. `region: "current"` does not need the
viewport to be followed.

In the sandboxed frame the options cross the port as plain data, checked on
both sides, and a picture is an `ImageBitmap` of at most the limits above,
which the host checks against the size it asked for: a bitmap of another size
is a failure. At most 8 pictures are asked for at once. A request the frame
finds malformed is answered with a `RasterError` `"invalid"`. The frame
follows the viewport only from the host's first listener to its last, and a
`get()` without one returns the last value the frame reported and asks it for
a fresh one: subscribe to follow the viewport there.

### Strings

`builtinTranslate(locale)` from `@exav/viewer` gives the built-in strings, in the
[33 languages](/viewer/react/#strings) of the React UI, for a host drawing its
own UI. All but English are a file of their own, and say everything in English until
`await loadLanguage(locale)` (`false` when the file could not be fetched). It has
exav's wording of its statuses and warnings (`error_<code>`,
`warning_<key>`, `archive_members`...). `errorKey(code)` gives the key of an
error's `code` (`error` for `pdf`, `error_<code>` for the others); a code the
table does not word comes back as its key, so show `error_file` then.

### PDF pages off the main thread

`createPdfRasterizer()` from `@exav/viewer/pdf` renders pages in a worker,
for a host keeping rasters of its own (thumbnails, sheets for offline use):
`open(id, data)`, `draw(id, page, longEdge)` to a PNG `Blob`,
`region(...)` to an `ImageBitmap`, `forget(id)`, `destroy()`. The engine
draws each document in a worker of its own, and the page only makes the picture
of it.

## Writing a plugin

A plugin is data and a dynamic import:

```ts
import type { FormatPlugin } from "@exav/viewer";

export function gltf(): FormatPlugin<Record<string, never>> {
  return {
    id: "gltf",
    match: { types: ["model/gltf-binary"], extensions: [".glb"] },
    capabilities: ["zoom"],
    options: {},
    // Nothing heavy may be reachable before this import.
    load: () => import("./gltf-renderer.js").then((m) => m.renderer),
    // Optional: what else opening a file fetches, for `viewer.prefetch`.
    prefetch: async () => ["/assets/gltf.wasm"],
  };
}
```

`viewer.prefetch` calls `load`, then fetches the URLs that `prefetch(assetBase)`
gives. Leave it out when the renderer's chunk is all there is. A chunk or a
worker the renderer starts later can be loaded in it, as its address is not
known once bundled. The formats of the package all have it: their type requires
it.

```ts
// gltf-renderer.ts
import type { Renderer } from "@exav/viewer";

export const renderer: Renderer = {
  async mount(host, ctx) {
    ctx.status({ phase: "loading" });
    const bytes = await ctx.source.bytes();       // or url(), blob()
    if (ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
    const view = draw(host, bytes);               // the plugin's own
    ctx.status({ phase: "ready" });
    return {
      controllers: { zoom: view.zoom },
      resize: () => view.resize(),
      destroy: () => view.free(),                 // everything: workers, contexts, URLs
    };
  },
};
```

The context also carries the plugin's `options`, the `file`, the viewer's
`assetBase` and `detector`, `controllers(next)` to publish controllers before
`mount` resolves, and `mountNested(host, file, options?)`, which archives use to
show a member with the same plugins. A plugin that decodes a format the
browser does not draw and shows the result as another one (HEIC drawn as an
image) passes `{ forward: true }`: its own status and controllers then follow
the nested session's as they change, and the UI behaves as if it were showing
the nested file itself:

```ts
async mount(host, ctx) {
  ctx.status({ phase: "converting", label: "Decoding the photo" });
  const png = await decodeHeic(await ctx.source.bytes());
  const nested = ctx.mountNested(host, { ...ctx.file, id: `${ctx.file.id}:png`, source: { blob: png }, format: "image" }, { forward: true });
  return { controllers: {}, destroy: () => nested.destroy() };
}
```

A handle may also have `replace(next)`, which shows another document of the
same format in place of this one (see [Replacing the document](#replacing-the-document));
without it `session.replace` answers `false`. A `mount` that throws ends in an error
status with the format's code; one aborted by `signal` ends quietly.

`match` is data: `types`, `extensions`, `containerTypes` and
`extensionOverrides`. Being data, the detection table can be exported
(`viewer.table()`) and checked against a server's copy. What the first bytes
say is exav's detection, which a plugin cannot extend: a format it does not
know is claimed by its type or its name.
