---
title: React UI
description: "@exav/viewer/react: ViewerProvider, ViewerBody and ViewerDialog, replacing any piece of the UI, the CSS custom properties, and the built-in strings in 33 languages."
---

`@exav/viewer/react` is the default UI, on React 19. It can be taken at
three depths: restyled with CSS custom properties, with some of its pieces
replaced, or not at all, a host drawing everything from `useSession` and the
[controllers](/viewer/api/#controllers).

```tsx
import "@exav/viewer/styles.css";
import { ViewerBody, ViewerDialog, ViewerProvider } from "@exav/viewer/react";
```

## ViewerProvider

One viewer for the components inside it.

| Prop | |
|---|---|
| `plugins` | The plugins, run in the page. Keep the list stable (a module constant, or `useMemo`): a new list starts a new viewer. |
| `viewer` | Instead of `plugins`: a viewer built elsewhere, used as it is (`createViewer`, or `createSandboxedViewer` from `@exav/viewer/frame`). |
| `assetBase` | Where the [runtime files](/viewer/integration/) are served. Default `"/exav-viewer/"`. Not used with `viewer`. |
| `sniffBytes` | Bytes read from the start of a file to tell what it is, as the option of the same name of `createViewer` (default 65,536; `0`: files are told by their name and type alone). Not used with `viewer`. |
| `sniffTimeoutMs` | How long the detection of a file's first bytes may take, in milliseconds, before the file's name and type decide, as the option of the same name of `createViewer` (default 30,000; `0`: no timeout). Not used with `viewer`. |
| `maxExtractedBytes` | The most bytes all the members of a ZIP (an Office file, an archive) may come to once inflated, read off its directory before the file reaches its engine; past it the file is refused as `too_large`. As the option of the same name of `createViewer` (default 536,870,912; `0`: no limit). Not used with `viewer`. |
| `maxMembers` | The most members a ZIP may have; past it the file is refused as `too_many_entries`. As the option of the same name of `createViewer` (default 20,000; `0`: no limit). Not used with `viewer`. |
| `maxCompressionRatio` | The most a member of a ZIP may inflate to, as a multiple of its compressed size; past it the file is refused as `too_compressed`. As the option of the same name of `createViewer` (default 1000; `0`: no limit). Not used with `viewer`. |
| `locale` | Picks the built-in strings by language (`"fr"`, `"de-AT"`, `"pt-BR"`...), among [33](#strings); English otherwise. Also the direction the UI is laid out in. |
| `translate` | Replaces the built-in strings: `(key, vars) => string`, for a host with its own i18n. |
| `components` | Replaces pieces of the UI (below). |

## ViewerBody

One file, filling its parent (give the parent a height). Its rails (a PDF's
sections; a drawing's layouts, ground and layers; an IFC model's categories and
storeys; the Part panel of an STL, OBJ, PLY, glTF or 3MF model, with its size
and figures) sit on its right, open on a wide screen and folded under 1024 px.
A button among the zoom buttons folds and unfolds them.

| Prop | |
|---|---|
| `file` | A [`ViewerFile`](/viewer/api/#files). A new `id` ends the previous session first. |
| `chrome` | `"default"`, or `"none"` for the surface alone. |
| `onStatus(status)` | Each status change. |
| `onPages(pages)` | The page or slide counter, for a host showing it elsewhere. With an archive member open, the member's. |
| `className` | |
| `children` | Drawn in the stage, over the surface: a node, or `({ session, status, controllers }) => node` for a host's own controls, such as zoom buttons that call `controllers.zoom.setScale(...)`. With an archive member open these are the archive's: follow `controllers.archive.opened.session` to reach the member's. |
| `ref` | A `ViewerBodyHandle`: `goToPage(page)` and `goToHighlight(id)`, on the session on screen (an archive member's when one is open), applied once its document is shown when called before. |

A PDF's section rail shows from two entries: an outline of one only jumps to
where the reader already is.

The element carries `data-phase` (`loading`, `ready`, `error`...), for a
host's styles and tests.

The same `file.id` with another `source` is the same document with other
bytes: it is replaced in place, and a PDF or an image keeps its zoom and
position ([Replacing the document](/viewer/api/#replacing-the-document)).

### Highlights

The file's [`highlights`](/viewer/api/#highlights) are shown when it opens,
and the view goes to `focusHighlight`, or the first. A new list or focus on
the same `file.id` is given to the session in place: the list is replaced and
the view goes to the new focus (a new object with the same values changes
nothing). To go back to a highlight the reader scrolled away from, call the
handle:

```tsx
import { useRef } from "react";
import { ViewerDialog, type ViewerBodyHandle } from "@exav/viewer/react";

const viewer = useRef<ViewerBodyHandle>(null);
const items = documents.map((d) => ({
  id: d.id,
  title: d.name,
  name: d.name,
  source: { url: d.url },
  highlights: d.evidence.map((e) => ({ id: e.id, page: e.page, text: e.quote, label: e.field })),
}));

<ViewerDialog ref={viewer} items={items} index={index} onIndexChange={setIndex} />;
// on a click on a value already shown
viewer.current?.goToHighlight(evidence.id);
```

`ViewerDialog` takes the same `ref`, for the body of the file it shows.

## In a sandboxed frame

The sandboxed frame's React side is in its own entry, `@exav/viewer/react/sandbox`,
so that a host that runs its engines in the page does not carry it:

```tsx
import { SandboxedViewer, SandboxedViewerProvider } from "@exav/viewer/react/sandbox";

// A provider for several bodies or a dialog:
<SandboxedViewerProvider sandbox={{ url: "https://viewer-frame.example-files.com/exav-frame/index.html" }} locale="fr">
  <ViewerBody file={file} />
</SandboxedViewerProvider>

// Or one file, a `ViewerBody` in a provider of its own:
<SandboxedViewer sandbox={{ url: "https://viewer-frame.example-files.com/exav-frame/index.html" }} file={file} locale="fr" />
```

`sandbox` is `{ url, formats?, options?, confirmLink?, confirmSave?, linkQuietMs?, startTimeoutMs?, frameTimeoutMs?, sniffTimeoutMs?, sniffBytes?, maxExtractedBytes?, maxMembers?, maxCompressionRatio?, delivery?, origins?, keys?, theme?, maxWorkPerSecond?, maxTextChars?, maxPathChars?, maxUrlChars?, maxListItems?, maxHighlights?, maxWarnings? }`
([Core API](/viewer/api/#the-viewer-in-a-sandboxed-frame), [Security](/viewer/security/)),
read once. The question before a document's link opens is the `link_confirm`
string (`link_confirm_mail` for a `mailto:` one); `confirmLink` replaces it.
The question before a file attached to an invoice is saved is `save_confirm`,
and `confirmSave` replaces it. `SandboxedViewerProvider` takes the
provider's `locale`, `translate` and `components`.

In the sandboxed mode the rails, pager, archive list and dialog are the
host page's, as in the page; what the engine draws is in the frame, whose
inside the host's styles do not reach: the custom properties below are read
where the file is mounted and sent to it (`theme`). The arrow keys and
Escape pressed while the focus is in the document reach the dialog and the
page, unless the document scrolls with them. A frame holds one file: another
`file.id` gets a new frame. Another source under the same id is replaced in
place where the format can, and keeps the zoom and position.

## ViewerDialog

A list of files in a modal `<dialog>`: previous and next (buttons, and the
arrow keys), "2 / 11", the page counter of a PDF, open in a new tab for a
URL that outlives the page, download, Escape to close. Every control is at
least 44 px.

```tsx
const [index, setIndex] = useState<number | null>(null);

<ViewerDialog
  items={items}               // ViewerFile & { title, hint?, download? }
  index={index}               // null: closed
  onIndexChange={setIndex}
  width="full"                // or "page": at most 72rem wide
  arrows="canvas"             // or "dialog": see below
  notice={<p>Internal</p>}    // a line between the header and the file
  actions={(item) => <ShareButton item={item} />}
  onDownloadError={(error, item) => report(error, item.id)}
/>;
```

`arrows` says who takes Left and Right when a model or a drawing has the
focus (a click gives it):

- `"canvas"`, the default: the canvas moves its view with them, and the
  dialog takes the keys no canvas took. A page zoomed wider than the view
  scrolls with them until its edge.
- `"dialog"`: the dialog always goes to the previous and next file, and the
  canvas keeps Up, Down, Shift and an arrow, `+`, `-` and `0`. A text box
  keeps its arrow keys, and so does a key with Ctrl, Alt or Meta.

Ctrl+F or Cmd+F with the focus anywhere in the dialog opens the find of a file
that has one (PDF, drawings, Word, PowerPoint and spreadsheets), and
`findKey={false}` leaves it to the browser:
see [Keyboard](/viewer/api/#keyboard). `ViewerBody` takes `findKey` too.

A PDF's side panel starts folded when the document has no outline; its button
says it holds the find. The side panel the user opened or folded stays so for
the files that follow, PDFs, drawings and models alike, until the viewer is
closed: a `ViewerDialog` closed, or a `ViewerBody` removed. Nothing is stored
on the computer. A panel opened by Ctrl+F is for that file only.

The canvases have the same choice in their own options, `arrowKeys: "all"`
(the default) or `"vertical"`, on `dwg()`, `dxf()`, `ifc()`, `step()`, `stl()`, `obj()`,
`ply()`, `gltf()` and `threemf()`. A canvas set to `"vertical"` leaves Left
and Right to the page, where the dialog takes them with either value of
`arrows`; it is the one to use for a host with a dialog of its own. In a
sandboxed frame the canvas is not in the page, so `arrows` does not reach it:
set `sandbox={{ url, options: { cad: { arrowKeys: "vertical" }, ifc: { arrowKeys: "vertical" }, model: { arrowKeys: "vertical" } } }}`, and `step` likewise.

Two more options of the same plugins, and of `options.cad`, `options.ifc`, `options.step` and
`options.model` of a sandbox, leave the canvas to the host. `keyboard: false`
makes a canvas take no key (and take no focus), so that the host's own `+`,
`-` and `0` stay its own. `wheel: "page"` leaves a plain wheel to the page,
which scrolls (a dialog's body, a long page holding a viewer), and `"pan"`
moves the view with it; Ctrl or ⌘ with the wheel, a pinch, zooms either way.
The default is `"zoom"`, where the canvas takes the wheel. See
[Keyboard](/viewer/api/#keyboard) and [Wheel](/viewer/api/#wheel).

`download.resolveUrl` signs a URL when the button is pressed (the server
names the file: `download=` is ignored across origins). Without it the
button is an anchor on the source URL; with neither, there is no button.

## Replacing a piece

Each piece is a component a host can replace through `components`. The
replacement receives the default as `Default`, to wrap it rather than
rewrite it:

```tsx
const components = {
  StatusOverlay: ({ Default, ...props }) =>
    props.status.phase === "error" ? <MyErrorCard format={props.format} /> : <Default {...props} />,
};

<ViewerProvider plugins={plugins} components={components}>
```

| Piece | Props | Shown |
|---|---|---|
| `Shell` | `open`, `onClose`, `title`, `width`, `children` | the dialog itself |
| `StatusOverlay` | `status`, `format` | over the surface while loading, converting, empty or failed |
| `Placeholder` | `state`, `label` | instead of the surface when `source` is null |
| `OutlineRail` | `outline`, `find`, `comments`, `layers` | a PDF's sections, find box, comments and layers; a Word file's sections, find box and comments |
| `PageBox` | `pages` | a PDF that numbers its pages itself: the page's label with its place, and a box that takes either |
| `DrawingRail` | `layers`, `storeys`, `layouts`, `ground`, `selection`, `find`, `info`, `format` | drawings and models |
| `SlidePager` | `pages` | a presentation's "Slide 2 / 9" |
| `SlideNotes` | `pages` | the current slide's speaker notes, folded, below it |
| `SheetTabs` | `sheets` | a workbook's sheets, as tabs below it, when there are several |
| `CellBar` | `sheets` | above a sheet: the selected cell's address, and its formula or whole value; says when the selection is too large to copy |
| `ArchiveList` | `archive` | an archive's members |
| `ArchiveBack` | `archive`, `name` | the bar back out of a member |
| `Warnings` | `warnings` | what a drawing, a model or a PDF lacks, or that the file was downloaded whole (with a button to dismiss it) |
| `ZoomControls` | `zoom` | zoom out, zoom in (a quarter each), and back to the fitted view once the zoom is not it, over the surface; shown for a mouse (`any-pointer: fine`) or when the browser reports no pointer (`none`), not on a touch screen, which pinches |
| `DragToggle` | `drag` | a PDF zoomed past the viewer: a hand to move the page by dragging (the default), a text cursor to select text |
| `PrintButton` | `pictures`, `pages` | prints what is drawn as pages, as [`printPictures`](/viewer/api/#printing) does, with its progress and a second press to stop it; not for models, media and archives |
| `PresentToggle` | `pages`, `pictures` | the slides alone, full screen on black: a click, Space, the arrows or a swipe turn them, Esc ends it on the slide shown last |
| `FullscreenToggle` | none | the viewer's box in full screen and back, where the browser has full screen; it is the host page that asks for it, so the frame needs no permission |
| `PanelToggle` | `open`, `title`, `hideLabel`, `icon`, `controls`, `toggle` | folds and unfolds the side panel; there when a rail is, on a touch screen too |
| `CommentsToggle` | `open`, `toggle` | lists a Word file's comments in the side panel and marks their text; there when the file has comments |

The seven last ones sit together at the bottom right of the surface. Print,
Present, full screen, the comments and the panel's toggle are buttons in one
group. Replace one with `() => null` to drop it, or with your own, which
receives the same props.

On a touch screen, which pinches and has no use for buttons for a mouse, the
element that has the attribute `data-pointer-only` is hidden, and a group left
with nothing else with it. The default zoom and drag groups and the full screen
button have it; so does a replacement of yours that should go as they do. One
without it is shown everywhere, which is what the panel toggle does.

### Hooks for your own controls

- `useFullscreen(() => element)` returns `{ supported, active, toggle }` for
  the element you give (your own box, or a viewer's `.exav-viewer-body`). The
  host page asks for full screen, so a sandboxed frame needs no permission. It
  is what `FullscreenToggle` is made of.
- `usePanel(info?)` returns `{ open, setOpen }`, the fold state of the side
  panel, shared by the rails and the toggle (outside a viewer, always open). A
  rail of your own gives `info` (`title`, `hideLabel`, `icon`, `controls`: its
  id) and the default toggle shows for as long as it is mounted; draw nothing
  when `open` is false. Without `info` it only reads and sets the state, as a
  `PanelToggle` of your own may.
- The zoom controller's `scale` is 1 at the fitted view: show your button back
  to it when `Math.abs(scale - 1)` is more than a hundredth, as `ZoomControls`
  does.

## Without the components

```tsx
import { useSession, useStore } from "@exav/viewer/react";

function Bare({ file }: { file: ViewerFile }) {
  const { status, controllers, ref } = useSession(file);
  const pages = useStore(controllers.pages);
  return (
    <div>
      <div ref={ref} style={{ height: 600 }} />
      {status.phase === "ready" && pages && <p>{pages.current} / {pages.total}</p>}
    </div>
  );
}
```

`useSession(file)` mounts the file into the element given to `ref` once it
is attached, follows its size, and ends the session when the file's id
changes or the component unmounts. Another `source` under the same id replaces
the document in place, or starts the session over where the format cannot. `useStore(store)` re-renders on each
change of a store.

## Styles

Every colour, radius and size is a custom property, set on an ancestor or
`:root`. `TOKENS` exports them with their defaults:

| Property | Default |
|---|---|
| `--exav-viewer-surface` | `#f1f5f9`, behind the file |
| `--exav-viewer-panel` | `#ffffff`, rails and bars |
| `--exav-viewer-border` | `#e2e8f0` |
| `--exav-viewer-text`, `--exav-viewer-text-strong`, `--exav-viewer-muted`, `--exav-viewer-faint` | `#334155`, `#0f172a`, `#64748b`, `#94a3b8` |
| `--exav-viewer-hover`, `--exav-viewer-active` | `#f8fafc`, `#f1f5f9` |
| `--exav-viewer-accent`, `--exav-viewer-on-accent` | `#0f172a`, `#ffffff` |
| `--exav-viewer-error`, `--exav-viewer-warning` | `#b91c1c`, `#b45309` |
| `--exav-viewer-media-bg` | `#0f172a`, behind video |
| `--exav-viewer-model-bg` | a light radial gradient, behind models |
| `--exav-viewer-highlight`, `--exav-viewer-highlight-current` | `rgb(250 204 21 / 0.45)`, a highlight's fill; `#ca8a04`, the outline of the one gone to |
| `--exav-viewer-radius` | `0.375rem` |
| `--exav-viewer-rail-width` | `15rem` |
| `--exav-viewer-tap` | `2.75rem`, the smallest control |
| `--exav-viewer-pager-room` | `4.5rem`, kept free below a slide for the pager over it |
| `--exav-viewer-font` | `inherit` |

The demo sets them for a dark theme under `prefers-color-scheme: dark`.

## Strings

The built-in strings are in 33 languages, and `locale` picks one, English
otherwise. Only English is in the package's code (`MESSAGES.en`, by key). The
others are a file of about 10 KB each, fetched when it is asked for, while the
document loads: the UI is not seen before its words are there, and is in English
when they cannot be fetched or take over three seconds. They are Arabic,
Brazilian Portuguese, Breton, Bulgarian, Chinese (simplified and traditional),
Czech, Danish, Dutch, Esperanto, French, German, Greek, Hungarian, Indonesian,
Italian, Japanese, Korean, Persian, Polish, Portuguese, Romanian, Russian,
Serbian (Cyrillic and Latin), Slovak, Slovenian, Spanish, Swedish, Turkish, Ukrainian and Uzbek. `LANGUAGES` lists their codes, and
`builtinLanguage("fr-CA")` gives the one a locale means: `fr-FR`, `pt_BR` and
`zh-TW` are understood. Arabic and Persian lay the panels and buttons out from
the right; the document itself keeps its own direction.

An app can hold some of them in its own bundle, where nothing is fetched for
them; the rest still are when asked for:

```ts
import { addLanguage } from "@exav/viewer/react";
import fr from "@exav/viewer/locales/fr";
import ptBR from "@exav/viewer/locales/pt-BR";

addLanguage("fr", fr);
addLanguage("pt-BR", ptBR);
```

A host whose own locale falls back to English (a design system that has fewer
languages, say) gives the viewer the language the person chose, not that one.

A `translate` function receives a key and a `count` for a plural, without the
suffix the table has (`_one`, `_few`, `_other`...). Variables are written
`{{name}}`:

```ts
const translate: Translate = (key, vars) => i18n.t(`viewer.${key}`, vars);
```

`MessageKey` is the union of the keys, so a host's table can be checked
against it.
