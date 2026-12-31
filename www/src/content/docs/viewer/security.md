---
title: Security
description: "What a hostile file can reach in @exav/viewer: the sandboxed frame and the in-page mode, the guarantees per browser, the headers to serve the frame with, the checks that keep them, and what remains."
---

A file opened in the viewer is untrusted, and so is every engine that
parses it: exav's own decoders (the Office engine among them), three.js,
the browser's. The question this
page answers is what a file can reach when one of them is made to run its
code: the host page, its session and its data, or a way to send anything
out.

## Two modes

| | Sandboxed frame | In the page |
|---|---|---|
| Set up with | `SandboxedViewerProvider sandbox` (`@exav/viewer/react/sandbox`), `createSandboxedViewer` (`@exav/viewer/frame`) | `ViewerProvider plugins`, `createViewer` |
| The engines run in | an `<iframe sandbox="allow-scripts">` per file, in an opaque origin | the host's page, in its origin |
| A compromised engine reaches | its own frame: the file it was given, and nothing else | the host's DOM, cookies, storage, and same-origin requests with them |
| Engines bundled by | the package (`dist/frame/app/`, built with it) | the host, from the peers it installs |
| Plugin options | plain data only | anything, functions included (overlays, `detail`, `onTap`) |
| A link the user follows in a document | opened by the host, after its question (`confirmLink`) | opened by the engine in a new tab (`noopener,noreferrer`), without a question |
| Extra serving | the frame's directory, with its headers | none |

The in-page mode stays for hosts that cannot serve a second origin or need
the image surface's overlays. It runs under the host's
[Content-Security-Policy](/viewer/integration/#content-security-policy)
and the checks below, but a bug in an engine there is a bug in the host.

## The sandboxed frame

```tsx
import { ViewerBody } from "@exav/viewer/react";
import { SandboxedViewerProvider } from "@exav/viewer/react/sandbox";

const sandbox = { url: "https://viewer-frame.example-files.com/index.html" };

<SandboxedViewerProvider sandbox={sandbox} locale="en">
  <ViewerBody file={file} />
</SandboxedViewerProvider>
```

The default UI (rails, pager, archive list, dialog) stays in the host page;
what the engine draws is in the frame. A host that draws its own UI does the
same from the session's controllers ([Core API](/viewer/api/#the-viewer-in-a-sandboxed-frame)):
page fields, zoom, sheet tabs, a player's controls, thumbnails and printing
all live in the page, and the frame holds the document alone.

### What makes it hold

These are properties of the browser, not of the viewer's code:

- **Opaque origin.** The iframe has `sandbox="allow-scripts"` and no
  `allow-same-origin`: its origin is `"null"`. It has no cookies and no
  storage (`document.cookie`, `localStorage`, `sessionStorage` and
  IndexedDB throw), it cannot touch the host's document, and every request
  it makes is cross-origin, without credentials.
- **No way out of the frame.** Without `allow-popups`,
  `allow-top-navigation`, `allow-downloads`, `allow-forms` or
  `allow-modals`, it cannot open a window, navigate the page, start a
  download, submit a form or show a dialog. `allow="autoplay"` and the
  frame's `Permissions-Policy` refuse it every powerful feature (camera,
  microphone, location, clipboard, fullscreen, payment...) but autoplay:
  without it, a player started by the page's own controls would refuse to
  play, as the click was in the page and not in the frame. What a
  compromised frame gains from it is sound or video starting by itself,
  once the user has interacted with the page.
- **Its own policy.** The frame's page is served with this
  Content-Security-Policy:

  ```
  default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src blob:;
  connect-src 'self'; img-src 'self' blob: data:; font-src 'self' blob: data:;
  media-src blob:; style-src 'self';
  base-uri 'none'; form-action 'none'; object-src 'none'; frame-src 'none';
  require-trusted-types-for 'script'; trusted-types exav-worker
  ```

  No `eval` or `new Function`; nothing fetched, shown or played from
  another origin; no plugin, no nested frame, no inline stylesheet. Origins
  given when the frame is deployed (below) are added: media origins to `img-src` and
  `media-src`, connect origins to `connect-src`. None by default.

  A page's policy does not restrict where the page navigates itself. The
  host page's policy does, for its frames: with `frame-src` and `child-src`
  naming the frame's origin and nothing else, the browser refuses any
  navigation of the frame to another address before a request is made. That
  host policy is required for every statement on this page that nothing is
  sent elsewhere.
- **Trusted Types.** Every sink that turns a string into markup or a script
  URL needs a policy's value. There is one, `exav-worker`, which accepts
  only the `blob:` URLs the frame makes to start its workers: no text is
  taken as markup.
- **One frame per file.** A new file gets a new frame; closing a file
  removes its frame, and its workers, wasm memory and WebGL contexts go
  with it. Nothing of one file is in the realm the next one opens in.
  `session.replace` is the exception: it gives the next document to the
  same frame, in the realm the one before ran in, to keep the zoom and
  scroll position. A host that needs each file isolated from the others
  mounts a new session for it (the React components do so for every new
  file id).

### The messages

The host makes a `MessageChannel` and hands one port to the frame in its
only `window.postMessage`, which names no origin (an opaque origin cannot
be named) and carries nothing else but the limits on the fields
(`maxTextChars` and the other five, below). Everything else goes over the
port:

| From | Messages |
|---|---|
| host | `open` (the file as its delivery says, below; its name and type, the paths of the files around it when it has a tree, the formats, the plugin options as plain data, the theme, its highlights), `command` (go to a page, zoom, fit, a layer on or off, a layout, the ground, open or leave an archive member, a sheet, play, pause, seek, the volume, set the highlights or go to one), `bytes` (the answer to a `read` or a `fetch`), `theme` (the page's colours again), `replace` (the next document of the session, delivered as `open` delivers the first), `raster` and `unraster` (a page as a picture, with its size and region; stop drawing it), `watch` and `unwatch` (follow the viewport, whose upkeep costs: from a first listener or a read to the last one leaving), `sniff` (what a file is, from its first bytes or its address), `ping` (whether the frame's main thread still runs), `prefetch` (to a frame that shows nothing: fetch what these formats need) |
| frame | `ready` (with its page's policy, and the formats it was published for), `status`, `controllers` and `state` (each controller's value; the viewport's only while the host watches it), `done` (a command finished), `replaced` (a `replace` finished, or refused, or the new document could not be shown and the one before was kept), `link`, `read` and `cancel` (bytes of a file read by ranges, the read naming the document it is for), `fetch` (a whole file of the tree the host listed, by its path), `key` (a key the document did not use), `rastered` (the picture asked for, with the region it shows, or why there is none), `sniffed` (the format a `sniff` found, or none), `findkey` (Ctrl+F or Cmd+F pressed in the frame), `pong` (the answer to a `ping`), `prefetched` (a `prefetch` finished) |

The protocol is versioned: the frame says which in `ready` (`PROTOCOL`, now 10),
and a host that does not speak it refuses the frame, so the page and the frame
must come from the same release. Version 10 added the `password` status, the
`goToLabel` command of `pages`, the `findkey` message (sent after the host's
`takeKey`), `prefetch` and `prefetched`, and the `comments` controller, whose
value the frame sends only while the host watches it. Version 9 put the limits on the fields in the
`hello` that carries the port (above). Version 8 added `ping` and `pong`
(`frameTimeoutMs`). Version 7 added the file's highlights to
`open`, the `highlights` controller (where each one is: its id, state, page
and boxes, never its label or text, which the host keeps) and its `set` and
`goTo` commands. Version 6 added `sniff` and `sniffed` (the detection below),
the `sniff` and `limits` options and the errors `damaged`, `wrong_type`,
`too_large`, `too_compressed` and `too_many_entries`. Version 5 added `replace`, `raster`,
`unraster`, `watch`, `unwatch` and the `viewport` controller, put the formats
a frame was published for in `ready`, put the document
in each `read`, and replaced `draw` and `drawn`. A `raster` the frame finds
malformed is answered by a `rastered` that says `invalid`.

A file shown with others around it (a drawing with the files its external
references name, a split archive's parts) has a tree: the host lists the paths
in `open`, and the frame asks for a file by one of them with `fetch`. The host
answers only for a path it listed, spelled as it listed it, reads at most
256 MiB for all its fetches together (a download whose size is not known is
stopped there) and keeps eight reads and fetches outstanding at most; any other
path, a file too large or a tree the file has none of is refused. A frame can
know, then, only the names the user gave the page together with the file, and
read no file the page did not hold.

A `replace` puts the next document in the frame's session, so that the zoom
and the scroll position stay (PDF, images). Only one is with the frame at a
time: while it is, the next is read by the host and waits for the answer,
and a newer call supersedes one still being read, or one that waits in the
frame for its password. Both documents' bytes stay
readable by their own `generation` until the frame answers `replaced`; after
it, only the one on screen is, and a read of the other is refused, so the frame can never be answered with
the new file's bytes for the old document's read. The host sends a
replacement only if the file's format is the one on screen and it is
delivered the way the first was (an image shown from a URL stays one: its
engine was made for it); otherwise `session.replace` resolves `false` and the
caller mounts a new session.

The host treats every message from the frame as hostile: each is checked
against the protocol's shapes (`ts/frame/protocol.ts`), copied field by
field, and dropped whole if any part does not match. Strings have length
limits and lists item limits; a colour must be hex or a colour function of
numbers (a CSS value could otherwise be a `url()` the host would fetch);
message keys are plain words; a player's numbers are within their ranges.
The default UI shows every string as text. A frame that loads a second
document, having navigated itself away, is removed and its file reported
unreadable.

The limits are options of `createSandboxedViewer`
([Core API](/viewer/api/#the-viewer-in-a-sandboxed-frame)), `0` turning one
off. Each field has one (`maxTextChars` 1,024, `maxPathChars` 4,096,
`maxUrlChars` 2,048, `maxListItems` 100,000, `maxHighlights` 1,000,
`maxWarnings` 64; `maxListItems` above 100,000 also raises the highest page
number taken from the frame): the frame is told them and cuts the names and lists it
can to them (layers, outline entries, sheets, warnings, an archive's member
list, shown partial), and a message that still goes beyond one is dropped
whole. The messages together have one budget, `maxWorkPerSecond` (500,000):
a message costs 250, 1 for each object and array and 1 for each 512 bytes,
and it is weighed before it is checked. A frame that goes past the budget, or
sends an object the protocol never carries, has its session failed, with the
document's error code and a cause naming the option; what it sent that can be
closed (a bitmap, a port) is closed.

A picture is an `ImageBitmap` of at most 16,384 pixels a side and 64 Mi
pixels in all, transferred: pixels only, which the host draws, prints or
encodes itself (the document's code never writes an image file or touches
the host's canvases); anything else is no picture, one that is not the size
asked for is a failure, and at most 8 are asked for at once. The options of a
`raster` (size, region, layout, fit, line weight, background) are checked
on both sides: numbers finite and bounded, a colour a hex value or a colour
function, never a `url()`. A key is one of Escape, the arrows,
Page Up and Down, Home and End, without Ctrl, Alt or Meta, at most 30 a
second, and only those the host listed (`keys`); it reaches the page as a
`keydown` dispatched on the `<iframe>`, `isTrusted` false. A frame could
press those keys at will (move to the next file, close the viewer), never
type or press a shortcut. The theme goes the other way, and the frame
checks it too: known properties only, colours, lengths and font names, so
that nothing in it is a URL.

A link the user follows in a document (a PDF's links, Word, Excel and
PowerPoint hyperlinks, a Markdown file's) becomes a `link` message. The host takes absolute `http:` and
`https:` URLs and `mailto:` addresses only (an address the frame is given
to read is `http:` or `https:` always), asks first (`confirmLink`, by default the browser's
`confirm`, translated in the React UI), one question at a time, and opens
it with `noopener,noreferrer`. It asks only when the user has just clicked
or pressed a key, in the page or in the frame (an activation in a frame
activates the pages around it): a frame cannot ask by itself. Browsers
without `navigator.userActivation` (Firefox before 120) skip that check.
After each answer the frame's links are dropped for `linkQuietMs` (2 seconds
by default), so that a frame cannot ask again as soon as one is answered.
Downloads and "open in a new tab" are the host's,
from the URLs and bytes it already has.

The files the frame hands to the host are those held in an invoice or a PDF,
one when the user presses Save: a `save` message with a name and the bytes.
The host acts only just after a click or a key press (browsers without
`navigator.userActivation` skip that check), and never when the option of its
kind is off: `options.invoice.save: false` for an invoice's,
`options.pdf.attachments: false` for a PDF's. The frame says which kind, so a
host that wants no file saved at all turns both off. It then asks (`confirmSave`), in the page,
outside the frame, showing the name and the size: the name is the one it saves
under, with any path removed and control characters, text-direction marks and
the other characters a file name may not hold replaced by `_`, and the size is
that of the bytes it holds. One question at a time, shared with the links',
with the same pause after it. The file is downloaded as
`application/octet-stream`. Its contents are the document's, so treat a saved
file as you would any attachment.

### How a file reaches the frame

`createSandboxedViewer({ delivery })` (and `SandboxedViewerProvider sandbox`)
choose it per kind of file:

```ts
delivery: {
  media: "url" | "blob",            // video, audio
  images: "url" | "blob",           // PNG, JPEG, GIF, WebP, AVIF: what browsers decode
  pdf: "ranges" | "blob" | "url",
  archive: "ranges" | "blob",
}                                   // every other format: "blob"
```

Defaults: PDF and archives `"ranges"`; video, audio and images `"url"` when
the file's URL is on one of `origins.media`, else `"blob"`. With no origins
configured, the frame can reach nothing beyond its own files, whatever the
delivery.

| Delivery | The frame is given | It can | It cannot |
|---|---|---|---|
| `"blob"` | the whole file, read by the host | read that file | reach the network, see the file's URL or the host's credentials |
| `"ranges"` | the size and the first 64 KiB; the rest when it asks, over the port | read any part of that file; make the host read parts of it again, up to 8 reads and 16 MiB outstanding at once | name another file or address (the host reads its own source, with its `init` and its re-signing), reach the network, see the URL |
| `"url"`, media and images | the file's address, on an `origins.media` origin | show or play anything on those origins in `<img>`, `<video>`, `<audio>`, without CORS; learn the address (a signed URL's query included); see an image's size, a video's duration; send requests to those origins with whatever it puts in their URLs | read the bytes (a cross-origin image taints a canvas), fetch from those origins |
| `"url"`, PDF | the file's address, on an `origins.connect` origin | fetch anything on those origins, and read what answers CORS to any origin (`Access-Control-Allow-Origin: *` or `null`); send requests to them with what it likes in them | send cookies (an opaque origin has none, and its requests are cross-site) |

`"url"` for a PDF is opt-in and weaker than `"ranges"`: a compromised
frame reads whatever its connect origins serve to an anonymous CORS
request. Give it an origin that serves only files meant for the user, by
signed URLs.

For `"ranges"`, the host treats every `read` as hostile: offsets and lengths
must be whole numbers, within the file, at most 4 MiB, with at most 8 reads
and 16 MiB outstanding; anything else is refused, and the frame's own
client keeps to the same limits. A read the frame cancels, or every read of
a session that ends, is aborted. The host checks each answer from the
server (`206`, the `Content-Range` asked, as many bytes); a server that
answers the first range request with the whole file (`200`), or without a
`Content-Range` it can read, gets a whole download instead, and the viewer
says so (a `source_read_whole` warning), as does the console.

For `"url"`, the host gives only an absolute `http(s)` address of at most
2,048 characters, without credentials in it, from a source without `init`
(an element cannot send headers), on one of the origins the frame's policy
names. With an explicit
`"url"`, any other address is an error before the frame gets anything; by
default, the file goes as a `Blob`. The image engine shows such an image
without `crossOrigin`, so nothing in the frame reads its pixels back.

The origins are fixed where the frame is deployed: its policy is a header
or its page's meta tag, not something the host can change at run time.
When it starts, the frame reports its page's policy; the host compares its
own `origins` with it and refuses a frame whose media or connect sources
are not exactly those (its own origin aside), with an error naming the
difference, rather than leave the policy to block requests quietly. A policy
served as a header only cannot be read by the frame: keep the meta tag the
deploy step writes in step with the headers.

### Serving the frame

The frame app is in the package, built: `dist/frame/app/`, with its engines in
`wasm/` and its fonts in `assets/fonts/`. The Vite plugin publishes them with
`exavViewer({ frameDir: "exav-frame" })`; other bundlers copy them with `npx
exav-viewer-assets public/exav-viewer --frame public/exav-frame`, or
[by hand](/viewer/integration/#copying-the-frame-by-hand).

Serve it from a registrable domain of its own that sets no cookies
(`example-files.com` beside `example.com`, as user content is often
served). The opaque origin already isolates it from the host's origin,
wherever it is served from; a separate site adds two things: the frame's
`connect-src 'self'` then reaches only the frame's own files (requests from
it carry no cookies, but a host endpoint that trusts its network position
would answer), and Chromium puts a cross-site frame in a process of its
own.

Every file under the frame's directory gets these headers:

| Header | Value |
|---|---|
| `Content-Security-Policy` | the policy above, then `; frame-ancestors https://app.example.com; sandbox allow-scripts` |
| `Permissions-Policy` | every feature refused but autoplay: `autoplay=*, accelerometer=(), camera=(), clipboard-read=(), clipboard-write=(), display-capture=(), encrypted-media=(), fullscreen=(), gamepad=(), geolocation=(), gyroscope=(), hid=(), identity-credentials-get=(), idle-detection=(), local-fonts=(), magnetometer=(), microphone=(), midi=(), otp-credentials=(), payment=(), picture-in-picture=(), publickey-credentials-create=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), storage-access=(), usb=(), window-management=(), xr-spatial-tracking=()` |
| `Referrer-Policy` | `no-referrer` |
| `X-Content-Type-Options` | `nosniff` |
| `Access-Control-Allow-Origin` | `*`: required, the opaque-origin frame and its workers fetch their own scripts and wasm in CORS mode |
| `Cross-Origin-Resource-Policy` | `cross-origin`, for a host that sets `Cross-Origin-Embedder-Policy` |

`frame-ancestors` (which hosts may embed the frame) and `sandbox` (the
frame stays sandboxed even when opened on its own) work only as headers. The
frame's `index.html` carries the policy in a meta tag as well, for static
hosts that set no headers (GitHub Pages): there, the iframe's `sandbox`
attribute is what isolates it. `frameHeaders(frameAncestors, origin, origins)` from
`@exav/viewer/frame` returns these headers, and the Vite plugin sets them
in development and `vite preview`.

WebKit matches `'self'` against nothing in a document whose origin is
opaque, where Chromium and Firefox match the document's URL. For Safari,
give the frame's own origin: `exavViewer({ frameOrigin })`,
`exav-viewer-assets --frame-origin`, or `frameCsp(origin)` in the headers;
it is written beside `'self'`.

The origins of `"url"` delivery go the same way: `exavViewer({
mediaOrigins, connectOrigins })`, `exav-viewer-assets --media-origin <o>
--connect-origin <o>` (each repeatable; the command prints the policy for
the headers), or `frameHeaders(frameAncestors, origin, { media, connect })`.
The viewer is given the same lists as `origins`.

nginx (the frame on its own site; `Permissions-Policy` abridged, take the
full list above):

```nginx
location /exav-frame/ {
    add_header Content-Security-Policy "default-src 'none'; script-src 'self' https://viewer-frame.example-files.com 'wasm-unsafe-eval'; worker-src blob:; connect-src 'self' https://viewer-frame.example-files.com; img-src 'self' https://viewer-frame.example-files.com blob: data:; font-src 'self' https://viewer-frame.example-files.com blob: data:; media-src blob:; style-src 'self' https://viewer-frame.example-files.com; base-uri 'none'; form-action 'none'; object-src 'none'; frame-src 'none'; require-trusted-types-for 'script'; trusted-types exav-worker; frame-ancestors https://app.example.com; sandbox allow-scripts" always;
    add_header Permissions-Policy "autoplay=*, camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), clipboard-write=(), fullscreen=()" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Access-Control-Allow-Origin "*" always;
    add_header Cross-Origin-Resource-Policy "cross-origin" always;
    types { application/wasm wasm; text/javascript js mjs; }
}
```

Caddy:

```
@frame path /exav-frame/*
header @frame {
	Content-Security-Policy "default-src 'none'; script-src 'self' https://viewer-frame.example-files.com 'wasm-unsafe-eval'; worker-src blob:; connect-src 'self' https://viewer-frame.example-files.com; img-src 'self' https://viewer-frame.example-files.com blob: data:; font-src 'self' https://viewer-frame.example-files.com blob: data:; media-src blob:; style-src 'self' https://viewer-frame.example-files.com; base-uri 'none'; form-action 'none'; object-src 'none'; frame-src 'none'; require-trusted-types-for 'script'; trusted-types exav-worker; frame-ancestors https://app.example.com; sandbox allow-scripts"
	Permissions-Policy "autoplay=*, camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), clipboard-write=(), fullscreen=()"
	Referrer-Policy "no-referrer"
	X-Content-Type-Options "nosniff"
	Access-Control-Allow-Origin "*"
	Cross-Origin-Resource-Policy "cross-origin"
}
```

Take the strings from `frameHeaders` rather than from this page when the
package is updated. The frame's files are named without hashes: serve them
`Cache-Control: no-cache`, or under a path with the package's version.

The host page's `frame-src` and `child-src` must name the frame's origin
and nothing else: they are what keeps the frame from navigating to any
other address (see "Its own policy"). A page whose policy does not name it
fails the session at once, with the origin to add; browsers report the
refusal as `frame-src` whichever of `frame-src`, `child-src` or
`default-src` applied. In this mode the page needs none of
what the engines need: no `worker-src blob:`, no `blob:` sources, no
`'unsafe-inline'` styles; `img-src blob:` only to print (`printPictures`).

The page runs no WebAssembly and starts no worker. What a file is, so that
a PDF named `.png` is shown as a PDF, is told in the frame, by exav's own
detection (`exav_viewer_sniff`, in a worker of the frame), from the first
64 KiB of the file (`sniffBytes`). The page sends the frame those bytes
where it reads the file anyway: a Blob, bytes or ranges it holds, or an
address it fetches for the frame (`delivery` "blob" or "ranges"), with a
range request to that address. A file the frame is given the address of
(`delivery` "url") is read by the frame where its policy lets it fetch the
address (a PDF, an image on an origin that is also a connect origin); video
and audio, and an image on a media origin alone, are told by their name and
type. The page takes from the frame only a format the frame was published
for; past `sniffTimeoutMs` (default 30,000, 0 for none) without an answer,
the name and type decide.

## Per browser

The frame's guarantees are asserted from inside the frame
(`e2e/frame.spec.ts`), served with its headers and again with its meta
policy alone, and its deliveries from the network (`e2e/delivery.spec.ts`:
who fetched what, in which ranges, how much of the file), in each browser
Playwright runs:

| Guarantee | Chromium | Firefox | WebKit |
|---|---|---|---|
| opaque origin, no referrer | tested | tested | tested |
| no cookie, storage or access to the parent | tested | tested | tested |
| no `eval`, `new Function`, string timer, `data:` import | tested | tested | tested |
| Trusted Types: no markup or script URL from a string | tested | tested | tested |
| nothing fetched, loaded or sent elsewhere (fetch, image, font, WebSocket, beacon) | tested | tested | tested |
| a navigation of the frame to another origin refused by the host page's policy (`frame-src`, `child-src`), before a request | tested | tested | tested |
| no popup, top navigation, download or form | tested | tested | tested |
| links only through the host, asked first, `noopener` | tested | tested | tested |
| a video by URL plays and seeks from its origin; an address elsewhere refused by the host and blocked by the policy | tested | tested | tested |
| a PDF and a ZIP by ranges read in part; reads outside the file or the limits refused | tested | tested | tested |
| a frame that navigates away is dropped | tested | tested | tested |
| every format opens | tested | tested, but WebGL formats (DWG, DXF, IFC, STL): no WebGL in the headless Firefox of the test machine | tested |

These are the browsers' current versions. An older one the viewer still
[runs in](/viewer/#browsers) may lack a layer: Safari has Trusted Types from
version 26, and before it the frame relies on the rest of the policy.

Browsers implement `Permissions-Policy` unevenly; the iframe's
`allow` attribute refuses the same features from the host's side. In Firefox and WebKit, a
frame that tries a download navigates itself to the file instead: the
host's `frame-src` refuses it, and the host drops the frame.

What is structural, in every browser above: the opaque origin, the sandbox
flags, the policy, Trusted Types. What relies on review: the host's checks
of the frame's messages, the frame app's own code (`ts/frame/app/`, which
installs the policy and starts the workers), and the reviewed sinks in the
dependencies (below).

## The checks that keep it

`scripts/test-viewer.sh`, in CI:

- **The package's own code** (`ts/`, `demo/src/`): `check-sinks.mjs` reads
  the syntax tree and fails on `eval`, the `Function` constructor, string
  timers, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `createContextualFragment`, `parseFromString`, `dangerouslySetInnerHTML`,
  `javascript:` URLs, `window.open`, `postMessage` to `"*"`, event-handler
  attributes, `href` or `src` set from a variable, `import()` or `new
  Worker` of a variable, unless the occurrence is on its reviewed list
  (each with its reason). An entry that matches nothing fails too.
- **The dependencies**, as built into the frame and the demo:
  `check-bundle-sinks.mjs` finds the same sinks in the minified code and
  allows only the reviewed occurrences, each recognised by the code around
  it: React's own `innerHTML` and `dangerouslySetInnerHTML` handling and its
  `javascript:` placeholders,
  three's `DOMParser` for a response type the viewer never asks for. A
  dependency update that brings another fails the build.
- **WebAssembly**: `check-wasm-imports.mjs` lists, for every module the
  frame and the demo ship, the imports it may have:

  | Module | May import | Memory |
  |---|---|---|
  | exav_viewer_image, exav_viewer_dwg, exav_viewer_model, exav_viewer_threemf, exav_viewer_dicom, exav_viewer_invoice, exav_viewer_text, exav_viewer_sheets, exav_viewer_slides, exav_viewer_docs, exav_viewer_table, exav_viewer_sniff | wasm-bindgen's plumbing (errors, its tables, an array of strings for exav_viewer_model and exav_viewer_sniff): no global, clock, randomness or I/O | capped: 1 GiB, 2 GiB, 3 GiB, 3 GiB, 2 GiB, 1 GiB, 256 MiB, 2 GiB, 2 GiB, 2 GiB, 256 MiB, 256 MiB |
  | exav_viewer_pdf | plumbing, and `performance.now`, for the time limit of a page | 2 GiB |
  | @exav/unpack-wasm | plumbing, `FileReaderSync` on the archive's `Blob`, a reader function the caller passes, arrays of members | 4 GiB |
  | the Office engine's modules (DOCX, XLSX, PPTX) | plumbing: no global, clock, randomness or I/O | 2 GiB each |

  A new import name, or one of this package's modules without its cap,
  fails the build.
- **Memory caps.** exav's modules are linked with a maximum
  (`maxMemoryMiB` in `scripts/wasm-modules.mjs`): past it an allocation
  fails, the module traps, its worker reports the file unreadable and is
  replaced. 1 GiB for images (the default decode limit is 256 MiB of
  RGBA, and the file, the decoded pixels and their RGBA copy are held at
  once), 2 GiB for drawings (the largest real drawing measured, 14 MB with
  75 layouts, peaks at 1.2 GiB), 3 GiB for IFC, STEP, STL, OBJ, PLY and glTF
  models and for 3MF (the file, its index and the meshes twice for the
  default 6 million triangles fit in 1.5), 2 GiB for DICOM (the file, its
  inflated data set and a decoded frame), 1 GiB for electronic invoices
  (the file, its XML tree, 512 MiB at most by default, and the page's
  data), 256 MiB for Markdown (a 2 MiB file, a tree of at most 100,000
  nodes), 2 GiB for each Office converter (the file, and the document and
  the package written, which the converter counts against its own limit of
  1 GiB by default), 2 GiB for a PDF drawn by exav's engine (the file, a
  page and its decoded pictures). A test decodes a picture whose RGBA copy needs more than its
  module's cap, and expects the trap and a fresh instance to work.
- **The policies, in the browser**: the demo's browser tests run each
  format in the frame under its policy, and fail on any violation any of
  its documents reports; the frame's guarantees run in Chromium, Firefox
  and WebKit. Each was seen to fail with its guarantee removed: the
  iframe's `sandbox` attribute (served with the meta policy alone, the
  frame reads the page's cookie), Trusted Types (`innerHTML` runs), `eval`
  allowed, `connect-src *`.

## What remains

- **Denial of service.** A file can keep its engine busy or make it use
  memory up to the caps (exav's modules) or to what the browser allows (the
  others) inside its frame. Timeouts stop exav's decoders, the Office engine
  included, which draws in a worker that is ended when its time is up; the frame is
  removed when the user moves on. In Chromium a cross-site frame has a
  process of its own; a same-site one may share the host's.
- **The images of a glTF, OBJ or 3MF.** The browser's own decoder reads them
  (PNG, JPEG or WebP; nothing is fetched, the bytes come from the file, from
  the files around it or from the 3MF package). Before one is sent to it, exav
  reads its size from its header:
  an image that would take more than `maxTextureBytes` decoded at the size it
  has is not sent, a larger one than `maxTextureSize` is scaled down as it is
  decoded, and no more than `maxTextures` are, with their decoded total held
  to `maxTextureBytes`. The decoder itself is the browser's, as for any image
  a page shows.
- **An external converter.** It is code the host chooses and installs, and it
  reads the hostile file with whatever engine it carries. In the sandboxed
  mode it runs in the frame, under the frame's policy like every engine; in
  the page, it has the page's rights. Its memory is the browser's: the
  `maxMemory` it is handed is a request it has to honour, and the viewer stops
  waiting after `timeoutMs`. The package's own converters (spreadsheets,
  presentations, drawings, text documents) need none.
- **Misleading content.** A document draws what it likes in its frame,
  including what looks like the host's own UI or a message telling the user
  to visit an address. It cannot submit a form or open a window, nor, under
  the host page's `frame-src` and `child-src`, send anything; its links go
  through the host's question.
- **The clipboard.** On a key press or a click in it, a frame can put
  text on the clipboard, as any page can: the copy of a selection, or of a
  spreadsheet's cells, goes through it. It reads the clipboard only from a
  paste the user makes into it.
- **What the host is told.** Layer names, outline titles, member names,
  page counts come from the document by design. They reach the host as
  checked text.
- **The frame's origin.** The frame can read any file its own origin
  serves, without credentials: serve nothing else there.
- **Delivery by URL.** Each media or connect origin is a place the frame can
  send requests to, with what it likes in their URLs, and, for connect
  origins, read from. Name only origins that serve the files themselves.
- **Reads by ranges.** A frame can make the host read its file again and
  again, within the limits on what is outstanding: traffic, not access.
- **Browsers.** A bug in the browser's sandbox, or a side channel between
  processes, is out of this design's reach; a separate site for the frame
  keeps it in another process where the browser isolates sites.
- **Static hosts.** Without headers, `frame-ancestors` and the CSP
  `sandbox` are absent: any page may embed the frame (it waits for a
  host's message and opens nothing on its own), and isolation rests on the
  embedding page's `sandbox` attribute.
