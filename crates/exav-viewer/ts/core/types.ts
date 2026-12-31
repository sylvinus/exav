import type { Translate } from "./messages.js";
import type { Store } from "./store.js";
import type { ARCHIVE_REFUSALS, ATTACHMENT_FAILURES, ERROR_CODES, LOAD_STEPS, REGION_SPACES } from "./vocab.js";

/** A rectangle in fractions of a page (0..1). */
export interface Region {
  x: number;
  y: number;
  width: number;
  height: number;
}

// ── Files ────────────────────────────────────────────────────────────────────

export type BuiltinFormat =
  | "pdf"
  | "image"
  | "docx"
  | "xlsx"
  | "pptx"
  | "csv"
  | "rtf"
  | "doc"
  | "odt"
  | "pages"
  | "ppt"
  | "odp"
  | "keynote"
  | "xls"
  | "ods"
  | "numbers"
  | "odg"
  | "visio"
  | "coreldraw"
  | "publisher"
  | "pagemaker"
  | "freehand"
  | "quarkxpress"
  | "zonerdraw"
  | "wpg"
  | "text"
  | "dwg"
  | "dxf"
  | "ifc"
  | "step"
  | "stl"
  | "obj"
  | "ply"
  | "gltf"
  | "3mf"
  | "invoice"
  | "dicom"
  | "video"
  | "audio"
  | "archive";

/** Format ids are the plugin ids. A host's own plugins may add more. */
export type FormatId = BuiltinFormat | (string & {});

/**
 * Where the bytes come from. Engines that stream (PDF, `<video>`) take a
 * URL as it is; the others read the whole file through the `SourceReader`.
 */
export type FileSource =
  | { url: string; init?: RequestInit }
  | { blob: Blob }
  | { bytes: Uint8Array }
  /** Read a piece at a time: PDF and ZIP open from what they need, the others read it all. */
  | { ranges: ByteRanges }
  /** Resolved when the file is opened, for a URL that is signed on demand. */
  | { resolve: (signal: AbortSignal) => Promise<string | Blob | Uint8Array> };

/** A file read by offset, on demand. */
export interface ByteRanges {
  /** In bytes. */
  readonly size: number;
  /** `length` bytes at `offset`, fewer only past the end of the file. */
  read(offset: number, length: number, signal: AbortSignal): Promise<Uint8Array>;
}

/** What the host knows before any byte is read. */
export interface FileInfo {
  /** Stable per file. A new id is a new session: a fresh engine, the old one freed. */
  id: string;
  /** Display name. The extension is read from it only when `path` is absent. */
  name: string;
  /**
   * The content type the host trusts. "", "application/octet-stream" and
   * "binary/octet-stream" mean unknown, and the extension decides.
   */
  type?: string;
  /**
   * Where the extension is read from when the type does not settle it: a
   * storage key, say, which a user cannot rename. Defaults to `name`.
   */
  path?: string;
  /** A link has no bytes: detection answers null. */
  kind?: "file" | "link";
  size?: number;
}

/**
 * The files around the one shown: a folder the user opened, the members of an
 * archive. A format that points at other files (a drawing's external
 * references) finds them here instead of asking the user for each.
 */
export interface FileTree {
  /** The path of the file shown, `/` separated, from the root of the tree. */
  path: string;
  /** Every file of the tree, this one included, by the same kind of path. */
  paths: readonly string[];
  /** The bytes of one of `paths`. */
  open(path: string, signal: AbortSignal): Promise<FileSource>;
}

export interface ViewerFile<Meta = unknown> extends FileInfo {
  /** `null` while the host has nothing to show yet; see `placeholder`. */
  source: FileSource | null;
  /** The files around this one, for the files it refers to. */
  tree?: FileTree;
  /**
   * Shown instead of a surface while `source` is null. "pending": the bytes
   * will arrive. "unavailable": they will not on this device. `label`
   * replaces the default message.
   */
  placeholder?: { state: "pending" | "unavailable"; label?: string };
  /** A format to use instead of detecting one: neither the name, the type nor the bytes are looked at. */
  format?: FormatId;
  /** Free data for plugin options resolved per file (markers, detail source...). */
  meta?: Meta;
  /**
   * Passages drawn marked over the document, where the format has the
   * `highlights` capability (PDF, Word, PowerPoint, text). On open the view goes to
   * `focusHighlight`, or to the first of them.
   */
  highlights?: readonly Highlight[];
  /** The `id` of the highlight to go to on open. */
  focusHighlight?: string;
}

// ── Highlights ───────────────────────────────────────────────────────────────

interface HighlightCommon {
  /** What `focusHighlight` and `HighlightsController.goTo` name it by. Default: its index in the list, as a string. */
  id?: string;
  /** A CSS colour for its boxes. Default: `--exav-viewer-highlight`. */
  color?: string;
  /** Its accessible name, and the boxes' tooltip. */
  label?: string;
}

/** Boxes on a page, placed by the host. */
export interface HighlightRects extends HighlightCommon {
  /** 1-based. */
  page: number;
  /** Fractions of the page as shown (0..1, origin at the top left). */
  rects: readonly Region[];
}

/**
 * A passage the viewer finds in the document's text. Case, accents, spaces,
 * punctuation and words cut by a hyphen at the end of a line are ignored;
 * "..." or "…" stands for text left out of the quote.
 */
export interface HighlightText extends HighlightCommon {
  /** 1-based: the page searched first, then the others. */
  page?: number;
  text: string;
}

export type Highlight = HighlightRects | HighlightText;

/** A highlight as the view has it: where it was found, or that it was not. */
export interface PlacedHighlight {
  id: string;
  /**
   * "pending": a text still being looked for. "missing": not found (or a
   * page that does not exist, or boxes in a format without pages).
   */
  state: "pending" | "shown" | "missing";
  /** 1-based; null while pending or missing, and for a format without pages (text). */
  page: number | null;
  /** Fractions of `page`, a box for each line; none for a format without pages. */
  rects: readonly Region[];
  color?: string;
  label?: string;
  /** The text looked for, for a `HighlightText`. */
  text?: string;
}

/** `current`: the id last gone to. */
export interface HighlightsController extends Store<{ items: readonly PlacedHighlight[]; current: string | null }> {
  /** Replaces the highlights shown. Does not move the view. */
  set(highlights: readonly Highlight[]): void;
  /** Brings the highlight into view, once found for a text still pending; to its page if it was not found. */
  goTo(id: string): void;
}

/** Reads the source once per session; cancelled and revoked when the session ends. */
export interface SourceReader {
  /** A URL an engine can fetch. For blob and byte sources, an object URL the session owns. */
  url(): Promise<string>;
  blob(): Promise<Blob>;
  /** The whole file. Office documents need it: `blob:` URLs answer no range requests. */
  bytes(): Promise<Uint8Array>;
  /** Fetch progress, `total` when the size is known. */
  progress: Store<{ loaded: number; total: number | null } | null>;
}

// ── Detection ────────────────────────────────────────────────────────────────

/**
 * How a plugin claims files. Detection is data, so the table can be exported
 * for a server-side copy (`Detector.table`).
 *
 *   0. `kind === "link"`: none.
 *   1. the type, exactly, against every plugin's `types`;
 *   2. the extension, against `extensions`, when the type is unknown, or is
 *      a container type (a zip, a compound file) and this plugin lists
 *      "container" in `extensionOverrides` (every .docx is a zip), or is one
 *      of the types this plugin lists there (a .csv typed `text/plain`);
 *   3. the type, exactly, against `containerTypes` (a zip is an archive);
 *   4. none.
 *
 * Plugins are tried in registration order within each step. The first bytes
 * of a file, when there are some (`Detector.detectFile`), give a type of
 * their own, which replaces the one the host trusts where the two disagree.
 */
export interface FormatMatcher {
  types?: readonly string[];
  /** Types this plugin claims only after the extension step. */
  containerTypes?: readonly string[];
  /** Lower case, with the dot: ".pdf". Matched with `endsWith`. */
  extensions?: readonly string[];
  /** Known types the extension may still answer over: "container", or types. */
  extensionOverrides?: readonly ("container" | (string & {}))[];
}

export interface Detector {
  /**
   * From the host's metadata alone (a type, a name). Synchronous, to decide
   * "viewer or new tab". The first bytes of the file can overrule it: see
   * `detectFile`.
   */
  detect(info: Pick<FileInfo, "type" | "path" | "name" | "kind">): FormatId | null;
  /**
   * From what `detect` knows and the start of the file, which exav's own
   * detection (the scanner's, in WebAssembly, in a worker) reads: the type
   * it gives replaces the host's, unless the format the host's metadata
   * names is one the bytes can be (a .docx is a zip). When the bytes say
   * nothing the viewer opens, `detect`'s answer stands, and so it does when
   * the engine fails (a warning is logged). `head` is the first `headBytes`
   * of the file, or all of it when it is shorter; `size` is the file's, when
   * `head` is not all of it. Rejects only when `signal` aborts.
   *
   * A ZIP that no name claims for another format (no name, or one an archive
   * has) is told by its directory when `tail` reads the end of the file (null:
   * it cannot): one that is an Office or OpenDocument package, and only one
   * of them, is that format, not an archive.
   */
  detectFile(
    info: Pick<FileInfo, "type" | "path" | "name" | "kind">,
    head: Uint8Array,
    size?: number,
    signal?: AbortSignal,
    tail?: (length: number) => Promise<{ bytes: Uint8Array; size: number } | null>,
  ): Promise<FormatId | null>;
  /**
   * `detectFile` for a file known by its name alone: an archive member. When
   * `head` is the whole file, its end is read from it, so a ZIP is told by
   * its directory too.
   */
  detectBytes(name: string, head: Uint8Array, size?: number, signal?: AbortSignal): Promise<FormatId | null>;
  /**
   * The content type exav's detection gives the start of a file, or "" when
   * it proves none the viewer opens (a text file, a format it has no viewer
   * for). Where there is no engine (a page without workers), "".
   */
  sniff(head: Uint8Array, size?: number, signal?: AbortSignal): Promise<string>;
  /**
   * How many bytes from the start of a file `sniff` and `detectFile` take
   * (`sniffBytes`); 0: no file is told by its bytes.
   */
  readonly headBytes: number;
  /**
   * What exav's readers find wrong with a file of `size` bytes that failed to
   * open as format `kind`, from its `head` and, where its format keeps its
   * directory at the end, its last bytes (`tail` reads them; null: it
   * cannot). Never rejects but when `signal` aborts: a file it cannot judge is
   * "not-inspected", which is not "valid".
   */
  inspect(
    kind: FormatId,
    head: Uint8Array,
    size: number,
    tail: (length: number) => Promise<{ bytes: Uint8Array; size: number } | null>,
    signal?: AbortSignal,
  ): Promise<Inspection>;
  /** The limits on a ZIP's directory the viewer was given (`maxExtractedBytes`, `maxMembers`, `maxCompressionRatio`; 0: none). */
  readonly limits: PackageLimits;
  /**
   * The limit that the directory of a file of `size` bytes named as format
   * `kind` goes past, with exav-unpack's reason, or null: within them all, a
   * format with no ZIP directory (a ZIP is looked at for the Office formats
   * and `archive`), or a file it cannot judge (no end of it to read).
   * Arguments as `inspect`. Never rejects but when `signal` aborts.
   */
  exceeds(
    kind: FormatId,
    head: Uint8Array,
    size: number,
    tail: (length: number) => Promise<{ bytes: Uint8Array; size: number } | null>,
    signal?: AbortSignal,
  ): Promise<{ code: "too_large" | "too_compressed" | "too_many_entries"; reason: string } | null>;
  /** The whole table as JSON, for a server-side copy and its parity test. */
  table(): DetectionTable;
}

/**
 * What `Detector.inspect` found. "valid": examined, and the package is sound.
 * "not-inspected": nothing was examined (a format it does not check, a server
 * that gives no end of the file). "signature-mismatch": the first bytes are
 * not those of the format the name gives. "invalid-package": a ZIP package
 * with no readable directory. "missing-part": a package without a part its
 * format requires.
 */
export type Inspection = "valid" | "not-inspected" | "signature-mismatch" | "invalid-package" | "missing-part";

/** The limits on a ZIP's directory, 0 for none (`ViewerConfig.maxExtractedBytes`, `maxMembers`, `maxCompressionRatio`). */
export interface PackageLimits {
  maxExtractedBytes: number;
  maxMembers: number;
  maxCompressionRatio: number;
}

export interface DetectionTable {
  formats: { id: FormatId; matcher: FormatMatcher }[];
  unknownTypes: readonly string[];
  /** The types of files that hold other files, which "container" stands for. */
  containerTypes: readonly string[];
}

// ── Plugins ──────────────────────────────────────────────────────────────────

export type Capability =
  | "pages"
  | "zoom"
  | "drag"
  | "outline"
  | "layers"
  | "storeys"
  | "layouts"
  | "ground"
  | "selection"
  | "info"
  | "find"
  | "comments"
  | "attachments"
  | "image-surface"
  | "nested"
  | "media"
  | "sheets"
  | "pictures"
  | "viewport"
  | "highlights";

export interface FormatPlugin<Options = unknown> {
  id: FormatId;
  match: FormatMatcher;
  capabilities: readonly Capability[];
  /** Options given to the factory, `pdf({ ... })`. */
  options: Options;
  /** Always a dynamic import: nothing heavy may be reachable before it. */
  load(): Promise<Renderer<Options>>;
  /**
   * What `Viewer.prefetch` fetches besides the chunk `load` imports, so the
   * format opens offline later: the URLs to fetch. It may fetch by itself what
   * has no URL to give, such as a worker or another chunk. Optional, as a
   * format may need nothing more; the built-in ones must say (`BuiltinPlugin`).
   */
  prefetch?(assetBase: string): Promise<readonly string[]>;
}

/** What the plugins of this package are: one that does not say what it fetches does not compile. */
export interface BuiltinPlugin<Options = unknown> extends FormatPlugin<Options> {
  id: BuiltinFormat;
  /** Everything a file of the format needs (`fetchNeeds`), or an empty list. */
  prefetch(assetBase: string): Promise<readonly string[]>;
  /** The formats a converted file is shown as, whose plugins are prefetched with it. */
  shownAs?: readonly BuiltinFormat[];
}

export interface Renderer<Options = unknown> {
  /**
   * Rejects with a `FormatMismatch` when the bytes are another format (see
   * `mismatchOf`): the session shows the file as that format, once.
   */
  mount(host: HTMLElement, ctx: RenderContext<Options>): RendererHandle | Promise<RendererHandle>;
}

export interface RenderContext<Options = unknown> {
  file: ViewerFile;
  options: Options;
  source: SourceReader;
  /** Aborted when the file changes or the viewer closes. */
  signal: AbortSignal;
  /** Where the host publishes the assets copied by `@exav/viewer/vite`. */
  assetBase: string;
  status(next: Status): void;
  /** Publish controllers before mount resolves (the UI follows them at once). */
  controllers(next: Controllers): void;
  detector: Detector;
  /**
   * A session showing `file` in `host`, with the same plugins: what an
   * archive does for a member, and a plugin does that decodes a format and
   * shows the result as another one (HEIC drawn as an image).
   *
   * `forward`: this session's status and controllers become the nested
   * session's, as they change, so that the UI follows the nested file as if
   * it were this one. A plugin that wraps a file in another does not wire
   * them by hand.
   */
  mountNested(host: HTMLElement, file: ViewerFile, options?: { forward?: boolean }): Session;
}

/** What `RendererHandle.replace` is given: the next document of the session. */
export interface ReplaceContext {
  file: ViewerFile;
  source: SourceReader;
  /** Aborted when the session ends or another `replace` supersedes this one. */
  signal: AbortSignal;
}

export interface RendererHandle {
  /** The container changed size (a rail folded, a tablet rotated). */
  resize?(): void;
  /**
   * Show another document of the same format in place of this one, keeping
   * what the user set (zoom, scroll position): a report's preview redrawn
   * after an option changed. Absent when the engine cannot; the session then
   * starts over with a new one (`Session.replace` says so). It resolves once
   * the new document is shown, and rejects, leaving the old one, if it
   * cannot be.
   */
  replace?(next: ReplaceContext): Promise<void>;
  /** Free everything: workers, WebGL contexts, bitmaps, object URLs. */
  destroy(): void;
  controllers: Controllers;
}

// ── Status ───────────────────────────────────────────────────────────────────

/**
 * What a load is doing, for a progress display; `progress` is the share of
 * that step done, absent when the step does not count. Steps come in this
 * order and a plugin goes through those it has: the engine's download, say,
 * only the first time.
 */
export type LoadStep = (typeof LOAD_STEPS)[number];

export type Status =
  /**
   * `label`: what the plugin is doing, worded for the user in the host's
   * language, shown instead of the stock message (a host's plugin decoding
   * a photo is not "preparing the model").
   */
  | { phase: "loading"; progress?: number; label?: string; step?: LoadStep }
  /** A step after the fetch that takes seconds and reports its progress. */
  | { phase: "converting"; progress?: number; label?: string; step?: LoadStep }
  /**
   * `partial`: something reached the screen and the engine then failed (an
   * Office file that lays out seven pages and throws on an embedded object).
   * The surface stays; the error is logged, not shown.
   */
  | { phase: "ready"; partial?: boolean }
  /** Parsed, nothing to draw: an IFC of property sets, an STL with no triangles. */
  | { phase: "empty" }
  /**
   * The document is encrypted and waits for its password. `reply` gives it;
   * absent when the viewer asks by itself (in a sandboxed frame). `wrong`: the
   * one given before did not open it.
   */
  | { phase: "password"; wrong?: boolean; reply?: (password: string) => void }
  | { phase: "error"; error: ViewerError };

/** The codes the built-in plugins report; a plugin of the host may use its own. */
export type BuiltinErrorCode = (typeof ERROR_CODES)[number];

export interface ViewerError {
  /**
   * The message key is "error" for pdf, `error_<code>` otherwise, looked up
   * in the host's `translate` like any other: a host's own code, `heic`, is
   * worded by its table's `error_heic` (or by `message`, below).
   * `drawing_version`: a DWG of a release the engine does not read (before
   * AutoCAD 2.1). `image_no_preview`: a camera RAW file that embeds no
   * preview. `needs_converter`: a format only an external converter reads,
   * and none is set (the cause is a `NeedsConverterError`, `kind`
   * "needs-converter", with the format's name). `damaged` and `wrong_type`:
   * a file of a format whose package or signature exav's readers check
   * (PDF, DOCX, XLSX, PPTX, ODT, ODS, ODP) that failed to open, when they
   * found the package unreadable or a part missing (`damaged`), or the first
   * bytes not those of the format (`wrong_type`); the cause is the failure.
   * `too_large`, `too_compressed` and `too_many_entries`: a ZIP-based file
   * (Office, archive) refused before it was opened because its directory goes
   * past `maxExtractedBytes`, `maxCompressionRatio` or `maxMembers`; the cause
   * is an `Error` with exav-unpack's reason.
   */
  code: BuiltinErrorCode | (string & {});
  /** Worded for the user in the host's language, shown instead of the stock message for `code`. */
  message?: string;
  cause?: unknown;
}

// ── Controllers ──────────────────────────────────────────────────────────────

export interface Controllers {
  pages?: PagesController;
  zoom?: ZoomController;
  drag?: DragController;
  outline?: OutlineController;
  layers?: LayersController;
  storeys?: StoreysController;
  layouts?: LayoutsController;
  ground?: GroundController;
  selection?: Store<Selection | null>;
  info?: Store<Record<string, number>>;
  /** DWG and DXF: a search of the drawing's text. PDF drawn by exav's engine: of its pages'. */
  find?: FindController;
  /** PDF, and a Word file that has comments, unless their `comments` option is off. */
  comments?: CommentsController;
  /** A page drawn with words of the viewer's own: invoices, DICOM, a PDF's link labels. */
  page?: { localize(t: Translate, locale?: string): void };
  image?: ImageSurface;
  archive?: ArchiveController;
  attachments?: AttachmentsController;
  media?: MediaController;
  sheets?: SheetsController;
  pictures?: PicturesController;
  viewport?: ViewportController;
  /** The file's `highlights`, where the format draws them. */
  highlights?: HighlightsController;
  /**
   * What the user should know about what is shown, as message keys
   * (`warning_<key>`) and counts: what is left out of the picture (a
   * drawing's external references, part of a model too large), or, in the
   * sandboxed frame, that a file to be read by ranges was downloaded whole
   * (`source_read_whole`).
   */
  warnings?: Store<readonly Warning[]>;
}

/**
 * A warning: the message `warning_<key>` with its count, and what it is
 * about when the view can name it (a drawing's entity types left out, the
 * files its external references point at), as written in the file.
 */
export interface Warning {
  key: string;
  count: number;
  names?: readonly string[];
}

/** PDF and DOCX report pages; PPTX reports slides. */
export interface PagesController
  extends Store<{
    unit: "page" | "slide";
    /** 1-based. */
    current: number;
    total: number;
    /** More pages than `total` are on their way. */
    more?: true;
    /** The page's own number ("iv", "A-3"), where the file numbers its pages itself. Text of the file. */
    label?: string;
    /** The slide's speaker notes, where it has some. Text of the file. */
    notes?: string;
  } | null> {
  goTo?(page: number): void;
  /**
   * Goes to the page labelled `text`, else to the page of that number. False
   * (or a promise of it) when there is neither: the view stays where it is.
   */
  goToLabel?(text: string): void | boolean | Promise<boolean>;
  next?(): Promise<void>;
  prev?(): Promise<void>;
}

/**
 * `scale` is 1 at the fitted view (what `fit()` goes back to), more when zoomed
 * in and less when zoomed out, so a button to go back is wanted when it is not
 * 1; `min` and `max` are its bounds, `max` possibly `Infinity`.
 */
export interface ZoomController extends Store<{ scale: number; min: number; max: number }> {
  /** `anchor` in container pixels; the centre by default. */
  setScale(scale: number, anchor?: { x: number; y: number }): void;
  fit(): void;
}

/**
 * What a mouse drag does on a document that scrolls (a PDF). `mode` is what
 * it does now: "pan" moves the page, as a hand does, "select" selects text.
 * `available` is whether there is a choice to make: a page larger than the
 * viewer, which is when dragging to pan is wanted. Below that, `mode` is
 * "select" whatever was chosen, and a toolbar has nothing to show.
 */
export interface DragController extends Store<{ mode: "pan" | "select"; available: boolean }> {
  /** The user's choice; it applies while `available`. */
  choose(mode: "pan" | "select"): void;
}

export interface OutlineEntry {
  title: string;
  /** 1-based. */
  page: number;
  /** 0 at the top level. */
  depth: number;
  /** Fraction of the page's height, or null for a destination with no position. */
  offset: number | null;
}

export interface OutlineController extends Store<readonly OutlineEntry[]> {
  /** Scrolls the heading under the eye, 12px below the top; the page top when `offset` is null. */
  goTo(entry: OutlineEntry): void;
}

export interface LayerItem {
  /** What `setVisible` takes: the layer name for CAD, the category for IFC. */
  id: string;
  name: string;
  /** CSS colour; "" where the layer has none (PDF). */
  color: string;
  visible: boolean;
  /** PDF: how deep in the document's own list. */
  level?: number;
  /** PDF: the document does not let it be switched. */
  locked?: boolean;
  /** PDF: a title in the list, with no layer of its own. */
  heading?: boolean;
}

export interface LayersController
  extends Store<{
    /** Decides the labels: layers of a drawing or a PDF, or categories of a model. */
    kind: "layers" | "categories";
    items: readonly LayerItem[];
  }> {
  setVisible(id: string, visible: boolean): void;
  setAll(visible: boolean): void;
}

export interface StoreyItem {
  /** What `setVisible` takes. */
  id: string;
  name: string;
  /** The storey's elevation in metres, when the file gives one. */
  elevation: number | null;
  visible: boolean;
}

/** IFC: the building storeys of a model, highest first, shown or hidden. */
export interface StoreysController extends Store<{ items: readonly StoreyItem[] }> {
  setVisible(id: string, visible: boolean): void;
  setAll(visible: boolean): void;
}

export interface LayoutsController
  extends Store<{
    items: readonly { id: string; name: string; isModel: boolean }[];
    current: string;
  }> {
  /** The status is "loading" until the new layout is drawn. */
  select(id: string): Promise<void>;
}

/**
 * What the search for `query` found: in a DWG or DXF, among the text of the
 * layers shown; in a PDF, in the text of its pages. `current` is the hit
 * the view is on, 0-based, or -1 for none. `capped`: there were more hits than
 * were looked for, which the plugin's `maxFindHits` sets. `searching`: pages
 * are still being read, and `count` may grow.
 */
export interface FindState {
  query: string;
  count: number;
  current: number;
  capped: boolean;
  searching?: boolean;
}

/**
 * Case and accents do not count; in a drawing, spaces and punctuation do not
 * either. The view goes to the first hit (a drawing's in reading order, a
 * PDF's on the page in view or the nearest one), and `next` and `prev` go on
 * round the hits.
 */
export interface FindController extends Store<FindState> {
  /** The search of the layout or document shown; an empty query clears it and stops it. */
  setQuery(query: string): void;
  next(): void;
  prev(): void;
  /**
   * Of a sandboxed frame only: while taken, Ctrl+F (Cmd+F) with the focus in
   * the frame does not open the browser's find and comes as a `keydown` on the
   * `<iframe>`. A UI with its own find box takes it, and lets go of it.
   */
  takeKey?(take: boolean): void;
}

/** An answer to a comment. Every string is the file's, as plain text. */
export interface CommentReply {
  author: string;
  /** ISO 8601, or "". */
  date: string;
  text: string;
}

/** A comment of a Word file or of a PDF (a sticky note, or the text attached to a markup). Every string is the file's, as plain text. */
export interface DocumentComment {
  /** For `CommentsController.open`; good for this document only. */
  id: string;
  /** 1-based. */
  page: number;
  /** The annotation's type: "Text", "Highlight", "FileAttachment" and the others; "Comment" of a Word file. */
  type: string;
  author: string;
  /** When it was last changed, ISO 8601, or "". */
  date: string;
  /** May hold line breaks. */
  text: string;
  /** The name of the file attached to it; `attachments` opens it. */
  file?: string;
  /** Word: marked as resolved. */
  resolved?: true;
  /** Where it is, in fractions of the page as shown; null when the file does not say. */
  area: RasterRect | null;
  replies: readonly CommentReply[];
}

export interface CommentsState {
  /** By page, then in the order of the file. */
  items: readonly DocumentComment[];
  /** The comment whose box is open. */
  open: string | null;
  /** Pages are still being read. */
  reading: boolean;
  /** More comments than are listed (`maxComments`), or more than a page is read for. */
  capped: boolean;
  /** The file is read from the web in parts: the list is not read until `CommentsController.read`. */
  ask?: boolean;
  /** `CommentsController.read` was called for this document. */
  asked?: boolean;
}

/**
 * The comments of a PDF or a Word file. Pages are read only while someone
 * subscribes: a list not shown reads nothing. Of a file read in parts,
 * nothing is read for the list before `read`.
 */
export interface CommentsController extends Store<CommentsState> {
  /** Goes to the comment and opens its box beside it; null closes the box. */
  open(id: string | null): void;
  /** Reads the list where the state says `ask`. */
  read(): void;
  /**
   * The document has comments, known before its pages are read, and its pages
   * show where they are only while the list is followed: a Word file.
   */
  readonly known?: true;
  /** The language of the box and of the comments' labels on the pages. */
  localize?(t: Translate, locale?: string): void;
}

export interface GroundController extends Store<"light" | "dark"> {
  /** Never fetches the file again, and keeps the layers hidden. */
  set(ground: "light" | "dark"): void;
  readonly colors: { light: string; dark: string };
}

/** IFC: one property or quantity of an element, as the file states it: the file's own text, never markup. */
export interface PropertyEntry {
  name: string;
  value: string;
  /** The symbol of its unit; empty for none. */
  unit: string;
}

/** IFC: a property set (`IfcPropertySet`) or a quantity set (`IfcElementQuantity`) of an element or of its type. */
export interface PropertySet {
  name: string;
  /** A quantity set, else a property set. */
  quantities: boolean;
  /** The set is its type's, not the element's own. */
  fromType: boolean;
  items: readonly PropertyEntry[];
}

/** IFC: what the file says of an element beyond where it is. Every string is the file's own text. */
export interface ElementDetails {
  /** The element's type object (`IfcWallType`): its class as the file writes it, and its name. */
  type: { class: string; name: string } | null;
  materials: readonly string[];
  /** The element's own sets, then its type's. */
  sets: readonly PropertySet[];
  /** There was more than the plugin's `maxPropertyBytes` of names and values: the lists are cut. */
  truncated: boolean;
}

/** IFC: the element last tapped. */
export interface Selection {
  name: string;
  category: string;
  /** The storey (or other spatial element) that contains it. */
  storey?: string;
  /** IFC: its GlobalId, when the file gives one. */
  globalId?: string;
  /**
   * IFC: what the file says of it: "waiting" while the engine reads it,
   * "unavailable" when it could not (the engine stopped, or kept no file).
   * Absent for a selection that has none to ask for.
   */
  details?: ElementDetails | "waiting" | "unavailable";
}

export interface ArchiveMember {
  index: number;
  /** Verbatim from the archive. Sanitise before using it as a file name. */
  name: string;
  /** As the archive declares it; -1 where it declares none (a gzip or xz stream). */
  uncompressedSize: number;
  encrypted: boolean;
}

export interface ArchiveController
  extends Store<{
    /** Directories left out: the tree is in the names. */
    members: readonly ArchiveMember[];
    /** How many members the archive has, when a sandboxed frame cut `members` to `maxListItems`. */
    total?: number;
    /** The index being extracted. */
    opening: number | null;
    /**
     * The member on screen: the file built for it, and the session showing
     * it, whose status and controllers the UI follows as for any file.
     */
    opened: { member: ArchiveMember; file: ViewerFile; session: Session } | null;
    /** Why the last member did not open, as a message key. */
    refused: { key: (typeof ARCHIVE_REFUSALS)[number] } | null;
    /**
     * "invoice": the members are the files packed in an invoice, which lists
     * them on its own page. "pdf": the files inside a PDF, listed by
     * `attachments`. Published only while one is open.
     */
    of?: "invoice" | "pdf";
  }> {
  open(index: number): Promise<void>;
  /** Back to the list; frees the member. */
  back(): void;
}

export interface Attachment {
  /** For `AttachmentsController`; good for this document only. */
  id: number;
  /** As the file has it: untrusted. */
  name: string;
  /** Bytes, where the file says. */
  size?: number;
}

export interface AttachmentsState {
  items: readonly Attachment[];
  /** There are more than are listed (`maxAttachments`), or more than are read. */
  capped: boolean;
  /** The one being read. */
  opening: number | null;
  /** Why one was not opened or saved, as a message key. */
  failed: { id: number; key: (typeof ATTACHMENT_FAILURES)[number] } | null;
}

/** The files inside a PDF. */
export interface AttachmentsController extends Store<AttachmentsState> {
  /** Shows the file in place of the pages (the `archive` controller), where the viewer can. */
  open(id: number): Promise<void>;
  /** Downloads it (from a sandboxed frame, the host does). */
  save(id: number): Promise<void>;
}

export interface MediaState {
  kind: "video" | "audio";
  paused: boolean;
  ended: boolean;
  /** In seconds. */
  currentTime: number;
  /** In seconds: 0 until known, Infinity for a live stream. */
  duration: number;
  /** Where the buffered range that holds `currentTime` ends, in seconds. */
  buffered: number;
  /** 0..1. */
  volume: number;
  muted: boolean;
  rate: number;
  /** Stalled for want of data. */
  waiting: boolean;
  /**
   * The browser refused to start playing without a click on the player
   * itself; a click on the surface plays it.
   */
  blocked: boolean;
}

/** Video and audio: for a host that draws its own player controls (`controls: "none"`). */
export interface MediaController extends Store<MediaState> {
  play(): Promise<void>;
  pause(): void;
  seek(seconds: number): void;
  setVolume(volume: number): void;
  setMuted(muted: boolean): void;
  setRate(rate: number): void;
}

/** The cells selected in a sheet. */
export interface SheetSelection {
  /** As a spreadsheet writes it: `B2`, `B2:D9`, `B:D` for whole columns, `2:9` for whole rows. */
  range: string;
  /** What the first cell selected holds, all of it: the sheet may show a number rounded, or a text cut. */
  text: string;
  /** Its formula, without the `=`. */
  formula?: string;
  /** False when a copy takes nothing: the cells are too many. */
  copies: boolean;
}

/** A sheet of a workbook. */
export interface SheetItem {
  index: number;
  name: string;
  /** The file hides it. */
  hidden?: true;
  /** The colour of its tab, `#rrggbb`. */
  color?: string;
}

/** XLSX: the workbook's sheets, the shown one by its `index`. */
export interface SheetsController
  extends Store<{
    items: readonly SheetItem[];
    current: number;
    /** Not there before the first sheet is read. */
    selected?: SheetSelection;
  }> {
  select(index: number): Promise<void>;
}

// ── Rasters ──────────────────────────────────────────────────────────────────

/**
 * The coordinates a format's regions are written in:
 *
 * - "page": fractions of a page (0..1, origin at the top left): PDF, Word,
 *   PowerPoint and the other office pages, a sheet.
 * - "pixels": pixels of the source image (origin at the top left).
 * - "drawing": drawing units of a CAD layout (y up), see `RasterOptions.layout`.
 * - "camera": a 3D camera.
 * - "frame": the whole picture (video): no region.
 */
export type RegionSpace = (typeof REGION_SPACES)[number];

/** A rectangle: `RegionSpace` "page", "pixels" or "drawing" regions. */
export interface RasterRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

/**
 * A 3D camera, "camera" regions. `aspect` is the width over the height the
 * camera was framed for (a viewer's canvas): what `fit` keeps of it when the
 * picture has another.
 */
export interface CameraRegion {
  /** World coordinates, in the model's axes. */
  position: readonly [number, number, number];
  target: readonly [number, number, number];
  /** Default (0, 1, 0), or (0, 0, 1) for a model the viewer shows Z up. */
  up?: readonly [number, number, number];
  projection: { type: "perspective"; fov: number } | { type: "orthographic"; height: number };
  aspect: number;
}

export type RasterRegion = RasterRect | CameraRegion;

/** How a picture of another shape than its region is made. */
export type RasterFit = "contain" | "cover";

/**
 * What a raster is asked for. The size: `longEdge`, or `width` and `height`
 * (one of the two alone takes the other from the region's shape). Past the
 * limits (`MAX_PICTURE_EDGE` on a side, `MAX_PICTURE_PIXELS` in all) a
 * `longEdge` is brought down to them; a `width` and `height` are refused with
 * a `RasterError` "too-large".
 */
export interface RasterOptions {
  longEdge?: number;
  width?: number;
  height?: number;
  /**
   * What to draw, in the coordinates of the controller's `space`; the whole
   * page, image or drawing extents when absent. "current": what the session
   * shows now (`Controllers.viewport`).
   */
  region?: RasterRegion | "current";
  /** CAD: the layout (`LayoutsController` id) the region and the page are those of. Default: the one shown. */
  layout?: string;
  /**
   * When the picture's shape is not the region's: "contain" (default) widens
   * the region to the picture's shape, so that all of it is drawn; "cover"
   * narrows it, so that the picture is filled. Never stretches.
   */
  fit?: RasterFit;
  /**
   * CAD: "screen" (default) draws lines as many pixels wide as the viewer
   * does at its own zoom; "scaled" scales them with the picture, as if the
   * viewer's zoom were brought up to the picture's size.
   */
  lineweight?: "screen" | "scaled";
  /**
   * PDF with exav's engine: "print" draws what the file means for paper (the
   * annotations marked to print, the layers' print state). XLSX: a page of
   * `PicturesState.printed`. Others ignore it.
   */
  use?: "screen" | "print";
  /**
   * A CSS colour (the formats check it: hex or a colour function) or
   * "transparent". Default: white for a document, the viewer's ground for
   * CAD and 3D. A format that cannot draw on transparency says so
   * (`RasterError` "unsupported") rather than ignore it.
   */
  background?: string;
  /** Stops the drawing: the promise rejects with a `RasterError` "aborted". */
  signal?: AbortSignal;
}

/** A picture drawn, and where from. */
export interface Raster {
  /** The caller owns it and closes it. */
  bitmap: ImageBitmap;
  width: number;
  height: number;
  page: number;
  /** CAD: the layout drawn. */
  layout?: string;
  space: RegionSpace;
  /** The region actually drawn, in the same coordinates as the one asked for: map picture pixels back with it. Absent for "frame". */
  region?: RasterRegion;
}

export type RasterType = "png" | "jpeg" | "webp";

export interface EncodeOptions {
  /** Default "png". JPEG has no transparency: it is drawn on `background`, or white. */
  type?: RasterType;
  /** 0..1 for "jpeg" and "webp". */
  quality?: number;
}

/** A raster encoded to an image file. */
export interface RasterBlob extends Omit<Raster, "bitmap"> {
  blob: Blob;
}

/**
 * Pages drawn as pictures: for thumbnails, printing, saving or analysing
 * what the session shows. A PDF's, Word's and PowerPoint's pages, a
 * spreadsheet's sheets, an image (one page), a drawing or a model (one page
 * for each layout / one for the model), a video (one page: the frame being
 * shown). `count` is the number of pages. Text and archives have none.
 */
export interface PicturesState {
  count: number;
  space: RegionSpace;
  /** PDF with exav's engine, Word and PowerPoint: each page's width and height in points. */
  paper?: readonly (readonly [number, number])[];
  /**
   * XLSX, once `forPrint` is done: the size in points of each page the sheet
   * shown is printed on. A `raster` with `use: "print"` counts these.
   */
  printed?: readonly (readonly [number, number])[];
}

export interface PicturesController extends Store<PicturesState> {
  /**
   * Page `page` (1-based) drawn at the requested size and region. Rejects
   * with a `RasterError`. The caller owns the bitmap and closes it. Drawn
   * again from the document's own data (vectors, geometry), not read off the
   * screen: sharp at any size, whatever the view's zoom.
   */
  raster(page: number, options?: RasterOptions): Promise<Raster>;
  /**
   * `raster`, then encoded by the page that owns the session (never by the
   * document's own code, in the sandboxed frame).
   */
  toBlob(page: number, options?: RasterOptions & EncodeOptions): Promise<RasterBlob>;
  /**
   * Page `page`, its longest side `longEdge` px (held to
   * `MAX_PICTURE_EDGE` and `MAX_PICTURE_PIXELS`), a document's page on white.
   * Null when it cannot be drawn. The caller owns the bitmap and closes it.
   */
  render(page: number, longEdge: number): Promise<ImageBitmap | null>;
  /** XLSX: splits the sheet shown in the pages the file prints it on (`PicturesState.printed`). */
  forPrint?(): Promise<void>;
}

/** What the session shows now, as a region of one page of its pictures. */
export interface Viewport {
  space: RegionSpace;
  /** 1-based; the page most in view. */
  page: number;
  /** CAD: the layout shown. */
  layout?: string;
  region: RasterRegion;
}

/**
 * The part of the document in view, in the coordinates of `pictures.space`;
 * null while nothing is drawn. Pass it as `region` to `pictures.raster`
 * (with `region: "current"`, or change it first) to draw what the user sees.
 *
 * Worked out for the formats where that costs (PDF, Word) only while the store
 * has a listener, and once for each `get` without one. In the sandboxed frame a
 * `get` returns the last value the frame reported and asks it for a fresh
 * one: subscribe to follow the viewport.
 */
export type ViewportController = Store<Viewport | null>;

// ── Image surface ────────────────────────────────────────────────────────────

/**
 * The image stage's transform. Screen = page * scale + (x, y), in container
 * CSS pixels; `page` is the image fitted to the container at scale 1.
 */
export interface ViewState {
  page: { width: number; height: number };
  container: { width: number; height: number };
  scale: number;
  x: number;
  y: number;
}

export interface ImageSurface extends Store<ViewState> {
  /** Fractions of the page under a client point, or null outside it. */
  toPage(clientX: number, clientY: number): { x: number; y: number } | null;
  /** Container pixels of a page fraction. */
  toScreen(fx: number, fy: number): { x: number; y: number };
  /**
   * The marker nearest to the container point `at` (a tap's `context.screen`)
   * within `radius` px (default 22), or null. Markers are placed by page
   * fractions, as `toScreen` takes them.
   */
  pick<T extends { x: number; y: number }>(markers: Iterable<T>, at: { x: number; y: number }, radius?: number): T | null;
  /**
   * Laid out in page pixels and transformed with the image: an overlay drawn
   * here pans and zooms with it. `--exav-viewer-scale` keeps a marker's screen size.
   */
  pageLayer: HTMLElement;
  /** Untransformed, above everything: HTML controls placed with `toScreen`. */
  screenLayer: HTMLElement;
}

/** Draws into an image surface's layers; `destroy` removes it. */
export interface OverlayHost {
  mount(surface: ImageSurface): { destroy(): void };
}

/**
 * Redraws part of the page sharp past the raster's resolution. `pageWidth`:
 * the whole page width in device pixels at the current zoom. A newer request
 * with the same `slot` supersedes an older one, which then resolves null. A
 * returned ImageBitmap is closed by the viewer.
 */
export type DetailSource = (request: {
  pageWidth: number;
  region: Region;
  slot: string;
  signal: AbortSignal;
}) => Promise<ImageBitmap | HTMLCanvasElement | null>;

// ── Viewer and sessions ──────────────────────────────────────────────────────

export interface ViewerConfig {
  plugins: readonly FormatPlugin<any>[];
  /** Where `@exav/viewer/vite` published the copied assets. Default "/exav-viewer/". */
  assetBase?: string;
  /**
   * How long the detection of a file's first bytes may take, in milliseconds,
   * before its worker is stopped and the file's name and type decide.
   * Default 30,000; 0: no timeout.
   */
  sniffTimeoutMs?: number;
  /**
   * How many bytes from the start of a file are read to tell what it is.
   * Default 65,536. A file given by an address is asked for them with a range
   * request (a server that ignores it is not read past them). 0: files are
   * told by their name and type alone, and no request is made for it.
   */
  sniffBytes?: number;
  /**
   * The most bytes all the members of a ZIP (an Office file, an archive) may
   * come to once inflated, read off its directory before the file reaches its
   * engine; past it the file is refused as `too_large`. Default 536,870,912
   * (512 MiB); 0: no limit. The limit of exav-unpack of the same name.
   */
  maxExtractedBytes?: number;
  /**
   * The most members a ZIP may have, directories included; past it the file
   * is refused as `too_many_entries`. Default 20,000; 0: no limit.
   */
  maxMembers?: number;
  /**
   * The most a member of a ZIP may inflate to, as a multiple of its
   * compressed size, once past 256 MiB (exav-unpack's rule for a stream); past
   * it the file is refused as `too_compressed`. Default 1000; 0: no limit.
   */
  maxCompressionRatio?: number;
}

export interface Viewer extends Detector {
  readonly plugins: readonly FormatPlugin<any>[];
  readonly assetBase: string;
  /** Renders `file` into `host`: one session per file id. */
  mount(host: HTMLElement, file: ViewerFile): Session;
  /** Fetches all that files of these formats need, without opening anything, for offline use. */
  prefetch(formats: readonly FormatId[]): Promise<void>;
}

export interface Session {
  /** The file on screen: the last one `replace` took. */
  readonly file: ViewerFile;
  /**
   * What the file is shown as. Where the first bytes of the file are read to
   * tell (`ViewerFile.format` not given, and `sniffBytes` not 0), it is the
   * format the name and type give until they are.
   */
  readonly format: FormatId | null;
  readonly status: Store<Status>;
  readonly controllers: Store<Controllers>;
  /**
   * Shows `file`, the same document under the same id with other bytes, in
   * place of the current one, keeping the zoom and scroll position where the
   * format can (PDF, images), in the page and in the sandboxed frame alike.
   * Resolves `true` when it did. `false`: this session cannot (another
   * format, a plugin without `replace`, a frame not started yet, a file
   * delivered another way than the first), and nothing was changed: mount a
   * new session, as for a new file. A new document that cannot be read ends
   * in an error status.
   */
  replace(file: ViewerFile): Promise<boolean>;
  resize(): void;
  destroy(): void;
}
