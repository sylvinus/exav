/**
 * The messages between a host page and the sandboxed frame (`frame/app/`).
 *
 * The host opens a MessageChannel and hands one port to the frame in its only
 * `window.postMessage`; everything else goes over the port. Each side checks
 * what it receives against the shapes below and drops what does not match:
 * the host treats every frame message as untrusted, since the frame runs the
 * parsers.
 */
import { BUILTIN_ORDER, CONVERTED_FORMATS, MATCHERS, TEXT_KINDS, textMatcher, WASM_IMAGES, type TextKind } from "../core/formats.js";
import { ARROW_KEYS, type ArrowKeys } from "../core/keys.js";
import { clipText, MAX_TEXT, shownName, shownPassage } from "../core/names.js";
import { WHEELS, type CanvasWheel } from "../core/wheel.js";
import { checkRasterOptions, checkRegion, isRasterErrorCode, MAX_PICTURE_EDGE, MAX_PICTURE_PIXELS, regionMatches, type RasterErrorCode } from "../core/pictures.js";
import { checkTheme, isColor, type FrameTheme } from "../core/theme.js";
import { plain } from "../comments/comments.js";
import { ARCHIVE_REFUSALS, ATTACHMENT_FAILURES, ERROR_CODES, LOAD_STEPS, REGION_SPACES } from "../core/vocab.js";
import { MAX_FIND_QUERY, MAX_HIGHLIGHT_RECTS, MAX_HIGHLIGHT_TEXT, MAX_HIGHLIGHTS } from "../core/highlights.js";
import type {
  AttachmentsState,
  BuiltinErrorCode,
  BuiltinFormat,
  DocumentComment,
  PicturesState,
  ElementDetails,
  FindState,
  FormatMatcher,
  Highlight,
  LayerItem,
  LoadStep,
  MediaState,
  CommentReply,
  CommentsState,
  OutlineEntry,
  PlacedHighlight,
  PropertyEntry,
  PropertySet,
  RasterOptions,
  RasterRegion,
  Region,
  RegionSpace,
  Selection,
  SheetItem,
  SheetSelection,
  StoreyItem,
  Viewport,
  Warning,
} from "../core/types.js";
import type { FramePolicy } from "./policy.js";

export { isColor };

/**
 * How a format of the frame is told by name and type, on both sides: an image
 * also by the types the frame decodes in WebAssembly, which browsers do not
 * draw, and text by the kinds and extensions the host chose (`options.text`,
 * which throws a `RangeError` when `text()` would).
 */
export function frameMatcher(id: BuiltinFormat, text?: FrameOptions["text"]): FormatMatcher {
  if (id === "text") return textMatcher(text);
  if (id !== "image") return MATCHERS[id];
  const all = [MATCHERS.image, WASM_IMAGES];
  return {
    types: all.flatMap((m) => m.types ?? []),
    extensions: all.flatMap((m) => m.extensions ?? []),
    extensionOverrides: all.flatMap((m) => m.extensionOverrides ?? []),
  };
}

/** Bumped on any change to the messages; both sides must agree. */
export const PROTOCOL = 10;

/** The `type` of the one `window.postMessage`, which carries the port. */
export const HELLO = "exav-frame/hello";

/** The one `window.postMessage`: `fields` are the limits the frame cuts what it sends to, and takes of the host. */
export interface HelloMessage {
  type: typeof HELLO;
  protocol: number;
  fields: FieldLimits;
}

// ── Limits ───────────────────────────────────────────────────────────────────

/** Default of `maxTextChars`: longest string taken from the frame (a layer name, an outline title). */
export { MAX_TEXT };
/** Default of `maxPathChars`: longest archive member name. */
export const MAX_PATH = 4096;
/** Default of `maxUrlChars`: longest link the frame may ask the host to open. */
export const MAX_URL = 2048;
/**
 * Default of `maxListItems`: most items in one list (layers, members, outline
 * entries...). Also the greatest page number taken (`maxPage`).
 */
export const MAX_ITEMS = 100_000;
/** The longest text or formula of a cell, or notes of a slide, taken from the frame: what Excel keeps in a cell. */
const MAX_PASSAGE = 32_767;
/** `XFD1048576:XFD1048576`, the longest a range is written. */
const MAX_RANGE = 21;
/** The longest side of a page's paper taken from the frame, in points. */
const MAX_PAPER_SIDE = 10_000_000;
/** The deepest an outline entry is taken as; a deeper one is said to be this deep. */
const MAX_OUTLINE_DEPTH = 64;
/** Pictures the host waits for at once. */
export const MAX_DRAWS = 8;
/** A `warnings` list: its entries (`maxWarnings`), the names one entry gives, and the length of each name. */
export const WARNINGS = { maxEntries: 64, maxNames: 16, maxName: 256 };

/**
 * What a frame may send, as the options of `createSandboxedViewer`; 0 is no
 * limit. The first six are per field, the frame cuts what it sends to them
 * (`fitSnapshot`) and the host refuses a message that goes beyond; the last
 * one ends the session when the messages of a second cost more than it.
 */
export interface FrameLimits {
  /** Longest name or text, in UTF-16 units. Default 1,024. */
  maxTextChars: number;
  /** Longest archive member name or file path. Default 4,096. */
  maxPathChars: number;
  /** Longest URL. Default 2,048. */
  maxUrlChars: number;
  /** Most items in one list. Default 100,000. */
  maxListItems: number;
  /** Most highlights in one list. Default 1,000. */
  maxHighlights: number;
  /** Most entries in a `warnings` list. Default 64. */
  maxWarnings: number;
  /** Work of the messages of any second, as `scan` counts it. Default 500,000. */
  maxWorkPerSecond: number;
}

/** The work one message costs before its contents, so that a flood of small ones is bounded too. */
export const WORK_PER_MESSAGE = 250;
/** Bytes that cost one unit of work: a long string or a buffer is cheap next to an object. */
export const BYTES_PER_WORK = 512;

export const DEFAULT_FRAME_LIMITS: FrameLimits = {
  maxTextChars: MAX_TEXT,
  maxPathChars: MAX_PATH,
  maxUrlChars: MAX_URL,
  maxListItems: MAX_ITEMS,
  maxHighlights: MAX_HIGHLIGHTS,
  maxWarnings: WARNINGS.maxEntries,
  maxWorkPerSecond: 500_000,
};

/** The per-field limits, which the frame is told in the `hello`. */
export const FIELD_LIMITS = ["maxTextChars", "maxPathChars", "maxUrlChars", "maxListItems", "maxHighlights", "maxWarnings"] as const;
export type FieldLimits = Pick<FrameLimits, (typeof FIELD_LIMITS)[number]>;

/** The limits of `config` over the defaults; each a whole number, 0 for no limit, else throws. */
export function checkFrameLimits(config: Partial<FrameLimits>): FrameLimits {
  const out = { ...DEFAULT_FRAME_LIMITS };
  for (const key of Object.keys(out) as (keyof FrameLimits)[]) {
    const n = config[key];
    if (n === undefined) continue;
    if (!Number.isSafeInteger(n) || n < 0) throw new RangeError(`${key}: a whole number, 0 for no limit, not ${String(n)}`);
    out[key] = n;
  }
  return out;
}

export const fieldLimits = (l: FrameLimits): FieldLimits => Object.fromEntries(FIELD_LIMITS.map((k) => [k, l[k]])) as FieldLimits;

/** The per-field limits as the checks use them: `Infinity` for none. */
export interface Caps {
  text: number;
  path: number;
  url: number;
  items: number;
  highlights: number;
  warnings: number;
}

const cap = (n: number) => (n === 0 ? Infinity : n);

export function capsOf(l: FieldLimits): Caps {
  return { text: cap(l.maxTextChars), path: cap(l.maxPathChars), url: cap(l.maxUrlChars), items: cap(l.maxListItems), highlights: cap(l.maxHighlights), warnings: cap(l.maxWarnings) };
}

/** The per-field limits in a `hello` the frame got: those that are whole numbers, else the defaults. */
export function checkFieldLimits(v: unknown): FieldLimits {
  const out = { ...DEFAULT_FRAME_LIMITS };
  if (isObject(v)) for (const key of FIELD_LIMITS) if (Number.isSafeInteger(v[key]) && (v[key] as number) >= 0) out[key] = v[key] as number;
  return fieldLimits(out);
}

/**
 * The limits the checks below use. The frame sets them once, from the host's
 * `hello` (`useCaps`); the host sets them for one call of `checkFrameMessage`.
 */
let caps = capsOf(DEFAULT_FRAME_LIMITS);

/** The frame's: the per-field limits of the host that embeds it. */
export function useCaps(c: Caps): void {
  caps = c;
}

/**
 * The keys the frame hands back to the host when the document does not use
 * them: moving between files, closing. Never one with Ctrl, Alt or Meta,
 * never one that types: a frame that could send those could press a host's
 * shortcuts.
 */
export const NAV_KEYS = ["Escape", "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "PageUp", "PageDown", "Home", "End"] as const;
export type NavKey = (typeof NAV_KEYS)[number];

/**
 * A file read by ranges: what the frame may ask of the host at once. The
 * frame keeps to them; the host refuses what goes beyond.
 */
export const READS = {
  /** Bytes in one read. */
  maxLength: 4 * 1024 * 1024,
  /** Reads outstanding. */
  maxReads: 8,
  /** Bytes outstanding, all reads together. */
  maxBytes: 16 * 1024 * 1024,
  /** The first bytes, sent with the file. */
  head: 65_536,
};

/** What the frame may know and ask of the files around the one it shows (`FileTree`). */
export const TREE = {
  /** Paths listed. */
  maxPaths: 20_000,
  /** Bytes of one file the host reads for the frame. */
  maxFileBytes: 256 * 1024 * 1024,
};

// ── Host to frame ────────────────────────────────────────────────────────────

/** Plugin options that are plain data, per plugin. Functions stay on the frame's side. */
export interface FrameOptions {
  /** The language of what the frame shows itself (a document's password), "fr" or "de-AT"; the browser's when not given. */
  locale?: string;
  pdf?: {
    /**
     * The folder of a font package, or a list of at most 16, relative to the
     * frame's page. The frame's policy lets them be read from the frame's own
     * origin and from `origins.connect`. `timeoutMs`: as in `PdfFonts`.
     */
    fonts?: { url?: string | readonly string[]; timeoutMs?: number };
    minZoom?: number;
    maxZoom?: number;
    drag?: "pan" | "select";
    prerenderMargin?: string;
    pageMaxPixels?: number;
    detailMaxPixels?: number;
    outlineMaxDepth?: number;
    outlineMaxEntries?: number;
    maxFindHits?: number;
    comments?: boolean;
    maxComments?: number;
    maxKeptPictureBytes?: number;
    attachments?: boolean;
    maxAttachments?: number;
    maxAttachmentBytes?: number;
  };
  /** For `docx()`, `xlsx()`, `pptx()` and `csv()`. */
  office?: {
    /** As `pdf.fonts`. */
    fonts?: { url?: string | readonly string[]; timeoutMs?: number };
    minZoom?: number;
    maxZoom?: number;
    drag?: "pan" | "select";
    prerenderMargin?: string;
    pageMaxPixels?: number;
    detailMaxPixels?: number;
    outlineMaxDepth?: number;
    outlineMaxEntries?: number;
    maxFindHits?: number;
    maxExtractedBytes?: number;
    maxArchiveEntries?: number;
    maxPartBytes?: number;
    maxPages?: number;
    maxSheetCells?: number;
    comments?: boolean;
    maxComments?: number;
    maxCommentBytes?: number;
    timeoutMs?: number;
  };
  image?: {
    minScale?: number;
    maxScale?: number;
    wheelStep?: number;
    wheel?: CanvasWheel;
    detailDelayMs?: number;
    detailMargin?: number;
    detailMaxPixels?: number;
    maxDecodeBytes?: number;
  };
  cad?: {
    arrowKeys?: ArrowKeys;
    keyboard?: boolean;
    wheel?: CanvasWheel;
    ground?: "light" | "dark";
    colors?: { light: string; dark: string };
    timeoutMs?: number;
    maxPrimitives?: number;
    maxDecompressedBytes?: number;
    maxEntities?: number;
    maxFindHits?: number;
    lineweights?: "drawing" | "always" | "never";
    monochrome?: boolean;
  };
  ifc?: {
    arrowKeys?: ArrowKeys;
    keyboard?: boolean;
    wheel?: CanvasWheel;
    ground?: "light" | "dark";
    colors?: { light: string; dark: string };
    highlight?: string;
    timeoutMs?: number;
    maxTriangles?: number;
    maxPropertyBytes?: number;
  };
  step?: {
    arrowKeys?: ArrowKeys;
    keyboard?: boolean;
    wheel?: CanvasWheel;
    ground?: "light" | "dark";
    colors?: { light: string; dark: string };
    highlight?: string;
    timeoutMs?: number;
    maxTriangles?: number;
    maxParts?: number;
  };
  invoice?: {
    maxBytes?: number;
    maxMemoryBytes?: number;
    timeoutMs?: number;
    save?: boolean;
  };
  dicom?: {
    maxBytes?: number;
    maxInflatedBytes?: number;
    maxFrameBytes?: number;
    maxElements?: number;
    maxTags?: number;
    timeoutMs?: number;
  };
  model?: {
    arrowKeys?: ArrowKeys;
    keyboard?: boolean;
    wheel?: CanvasWheel;
    surface?: number;
    zUp?: boolean;
    timeoutMs?: number;
    maxTriangles?: number;
    maxPoints?: number;
    maxBufferBytes?: number;
    maxTextureBytes?: number;
    maxTextureSize?: number;
    maxTextures?: number;
  };
  archive?: { maxExtractedBytes?: number; maxMembers?: number };
  /** For the converted Office formats (`rtf()`, `doc()`...). */
  conversion?: { timeoutMs?: number; maxMemory?: number; converter?: "exav" | "external" | Partial<Record<BuiltinFormat, "exav" | "external">>; externalConverter?: string };
  /** "none": no player controls in the frame, for a host drawing its own (`MediaController`). */
  media?: { controls?: "native" | "none" };
  /**
   * The frame's detection of the files inside an archive: the host's
   * `sniffTimeoutMs` and `sniffBytes`, which it sets here itself.
   */
  sniff?: { timeoutMs?: number; bytes?: number };
  /** Which text the frame claims, as `text()` of `@exav/viewer/text` takes it: `kinds` and `extensions`. The host's own detection uses the same. */
  text?: { kinds?: TextKind[]; extensions?: string[] };
  /**
   * The limits on a ZIP's directory the frame applies before it opens an
   * Office file or an archive: the host's `maxExtractedBytes`, `maxMembers` and
   * `maxCompressionRatio`, which it sets here itself.
   */
  limits?: { maxExtractedBytes?: number; maxMembers?: number; maxCompressionRatio?: number };
}

/**
 * How the file's bytes reach the frame. `blob`: whole. `url`: an address the
 * frame's policy allows, for an element or the PDF engine to fetch. `ranges`: its
 * size and first bytes; the rest on request (`read`).
 */
export type OpenSource = { kind: "blob"; blob: Blob } | { kind: "url"; url: string } | { kind: "ranges"; size: number; head: ArrayBuffer };

export interface OpenMessage {
  type: "open";
  /** The formats the frame may use, in detection order. */
  formats: readonly BuiltinFormat[];
  file: { name: string; type: string; path: string; format: BuiltinFormat | null };
  source: OpenSource;
  /** The files around it: their paths, which the frame asks for by a `fetch`. */
  tree?: { path: string; paths: string[] };
  options: FrameOptions;
  theme: FrameTheme;
  /** The file's highlights, each with its id, and the one to go to (`ViewerFile.focusHighlight`). */
  highlights?: FrameHighlight[];
  focusHighlight?: string;
}

/** A highlight as the frame is given it: its id always set. */
export type FrameHighlight = Highlight & { id: string };

/** The answer to a `read`: the bytes, exactly as many as asked (fewer only at the end of the file), or why not. */
export type BytesMessage = { type: "bytes"; id: number; data: ArrayBuffer } | { type: "bytes"; id: number; error: BytesError };

export const BYTES_ERRORS = ["refused", "failed"] as const;
export type BytesError = (typeof BYTES_ERRORS)[number];

/** The page's theme changed (`SandboxedViewer.restyle`). */
export interface ThemeMessage {
  type: "theme";
  theme: FrameTheme;
}

/**
 * A page drawn as a picture (`PicturesController.raster`), answered by a
 * `rastered` with the same id. `options` are the request's, without its
 * signal (`unraster` is that).
 */
export interface RasterMessage {
  type: "raster";
  id: number;
  session: number;
  page: number;
  options: Omit<RasterOptions, "signal">;
}

/** A picture no longer wanted. Its `rastered` still comes. */
export interface UnrasterMessage {
  type: "unraster";
  id: number;
}

/**
 * The next document of the session: the file with other bytes, as `open`
 * gave the first. `generation` numbers the documents (0 is the one `open`
 * gave): the frame names it in each `read`, so that the host answers from the
 * bytes of the document asked about while two are alive. Answered by a
 * `replaced` with the same call.
 */
export interface ReplaceMessage {
  type: "replace";
  call: number;
  generation: number;
  file: OpenMessage["file"];
  source: OpenSource;
}

/**
 * What a file is, asked of the frame, which holds exav's detection module:
 * its first bytes (at most `sniff.bytes` of them) and its size, or the
 * address the frame is given the file at, whose first bytes it reads itself.
 * Answered by a `sniffed` with the same call.
 */
export interface SniffMessage {
  type: "sniff";
  call: number;
  /** The formats the host opens, in detection order. */
  formats: readonly BuiltinFormat[];
  file: { name: string; type: string; path: string };
  source: { kind: "head"; head: ArrayBuffer; size: number } | { kind: "url"; url: string };
  sniff: NonNullable<FrameOptions["sniff"]>;
  /** What the host's `options.text` says, for the frame's detection to be the host's. */
  text?: FrameOptions["text"];
}

/** The commands a host gives the frame: the actions of each controller. The frame has a handler for each (`COMMAND_HANDLERS`), the host calls them through `command`. */
export const COMMANDS = {
  pages: ["goTo", "goToLabel", "next", "prev"],
  zoom: ["setScale", "fit"],
  drag: ["choose"],
  outline: ["goTo"],
  layers: ["setVisible", "setAll"],
  storeys: ["setVisible", "setAll"],
  layouts: ["select"],
  ground: ["set"],
  find: ["setQuery", "next", "prev", "takeKey"],
  comments: ["open", "read"],
  archive: ["open", "back"],
  attachments: ["open", "save"],
  media: ["play", "pause", "seek", "setVolume", "setMuted", "setRate"],
  sheets: ["select"],
  pictures: ["forPrint"],
  highlights: ["goTo", "set"],
} as const satisfies { [K in ControllerKey]?: readonly string[] };

export type CommandTarget = keyof typeof COMMANDS;
export type CommandAction<T extends CommandTarget = CommandTarget> = (typeof COMMANDS)[T][number];
/** `target.action`, as the frame names a handler. */
export type CommandName = { [T in CommandTarget]: `${T}.${CommandAction<T>}` }[CommandTarget];
export const COMMAND_TARGETS = Object.keys(COMMANDS) as CommandTarget[];

export interface CommandMessage {
  type: "command";
  /** Answered by a `done` with the same number. */
  call: number;
  session: number;
  target: CommandTarget;
  action: string;
  args: readonly unknown[];
}

/**
 * The controllers whose store the frame follows only on request, because
 * working its value out costs: the frame reports it (`state`) from a `watch`
 * until the matching `unwatch`. Until then its value in `controllers` is null.
 */
export const WATCHED_KEYS = ["viewport", "comments"] as const satisfies readonly ControllerKey[];
export type WatchedKey = (typeof WATCHED_KEYS)[number];

/** Someone follows the store of `key` (a first listener, or a read), or no one does any more. */
export interface WatchMessage {
  type: "watch" | "unwatch";
  session: number;
  key: WatchedKey;
}

/** Whether the frame's main thread still runs. Answered by a `pong`, from that thread, at any time after the frame's `ready`. */
export interface PingMessage {
  type: "ping";
}

/**
 * To a frame that shows nothing: fetch what these formats need, so that the
 * browser's cache holds it (`Viewer.prefetch`). Answered by a `prefetched`.
 */
export interface PrefetchMessage {
  type: "prefetch";
  formats: readonly BuiltinFormat[];
  options: FrameOptions;
}

export type HostMessage = OpenMessage | CommandMessage | BytesMessage | ThemeMessage | RasterMessage | UnrasterMessage | ReplaceMessage | WatchMessage | PingMessage | SniffMessage | PrefetchMessage;
/** The frame has a handler for each (`HOST_HANDLERS`). */
export type HostMessageType = HostMessage["type"];
const HOST_MESSAGE_TYPES: { [T in HostMessageType]: true } = { open: true, command: true, bytes: true, theme: true, raster: true, unraster: true, replace: true, watch: true, unwatch: true, ping: true, sniff: true, prefetch: true };
/** The `type` of a message the host sends, or null; its shape is for the check of that type. */
export const hostMessageType = (v: unknown): HostMessageType | null =>
  isObject(v) && typeof v.type === "string" && Object.hasOwn(HOST_MESSAGE_TYPES, v.type) ? (v.type as HostMessageType) : null;

// ── Frame to host ────────────────────────────────────────────────────────────

export type StatusSnapshot =
  | { phase: "loading" | "converting"; progress?: number; step?: LoadStep }
  | { phase: "ready"; partial?: boolean }
  | { phase: "empty" }
  /** The frame is asking for the document's password, inside itself. */
  | { phase: "password"; wrong?: boolean }
  | { phase: "error"; code: ErrorCode };

/** The built-in codes (`ERROR_CODES`): the frame's plugins are the package's own. */
export type ErrorCode = BuiltinErrorCode;

export interface ArchiveSnapshot {
  members: readonly { index: number; name: string; uncompressedSize: number; encrypted: boolean }[];
  /** How many members the archive has, when `members` was cut to `maxListItems`. */
  total?: number;
  opening: number | null;
  /** The member on screen, shown by the nested session `session`. */
  opened: { member: { index: number; name: string; uncompressedSize: number; encrypted: boolean }; name: string; format: string | null; session: number } | null;
  refused: { key: (typeof ARCHIVE_REFUSALS)[number] } | null;
  /** "invoice": the members are the files packed in an invoice; "pdf": inside a PDF. */
  of?: "invoice" | "pdf";
}

/** The value of each controller's store, as the frame sends it. */
export interface Snapshots {
  pages: { unit: "page" | "slide"; current: number; total: number; label?: string; notes?: string; more?: true } | null;
  zoom: { scale: number; min: number; max: number };
  drag: { mode: "pan" | "select"; available: boolean };
  outline: readonly OutlineEntry[];
  layers: { kind: "layers" | "categories"; items: readonly LayerItem[] };
  storeys: { items: readonly StoreyItem[] };
  layouts: { items: readonly { id: string; name: string; isModel: boolean }[]; current: string };
  ground: "light" | "dark";
  selection: Selection | null;
  info: Record<string, number>;
  find: FindState;
  /** Null until the host follows it (`WATCHED_KEYS`). */
  comments: CommentsState | null;
  warnings: readonly Warning[];
  archive: ArchiveSnapshot;
  attachments: AttachmentsState;
  media: MediaState;
  sheets: { items: readonly SheetItem[]; current: number; selected?: SheetSelection };
  pictures: PicturesState;
  viewport: Viewport | null;
  /** Where each highlight is; its label, colour and text are the host's own. */
  highlights: { items: readonly Pick<PlacedHighlight, "id" | "state" | "page" | "rects">[]; current: string | null };
}

export type ControllerKey = keyof Snapshots;

/** What a controller has besides its store. */
export interface Statics {
  pages?: { goTo: boolean; label: boolean; step: boolean };
  ground?: { light: string; dark: string };
  comments?: { known: boolean };
}

export type FrameMessage =
  /**
   * `policy`: the frame page's own Content-Security-Policy, null when it carries none in a meta tag.
   * `formats`: the formats it was published for (`formats` of the Vite plugin), null for all of them.
   */
  | { type: "ready"; protocol: number; policy: FramePolicy | null; formats: readonly BuiltinFormat[] | null }
  | { type: "status"; session: number; status: StatusSnapshot }
  /** The session's controllers changed: these keys, with their values now. */
  | { type: "controllers"; session: number; values: Partial<Snapshots>; statics: Statics }
  | { type: "state"; session: number; key: ControllerKey; value: unknown }
  | { type: "done"; call: number; ok: boolean }
  /** A link the user followed in the document. The host decides. */
  | { type: "link"; url: string }
  /** A file held in the document that the user asked to save: the frame cannot download. The host decides. `of`: a file inside a PDF. */
  | { type: "save"; name: string; data: ArrayBuffer; of?: "pdf" }
  /** Ctrl+F or Cmd+F pressed in the frame while the host has the find's key (`find.takeKey`). */
  | { type: "findkey" }
  /** Bytes of the document `generation` read by ranges, answered by a `bytes` with the same id (unique over the frame's life). */
  | { type: "read"; id: number; generation: number; offset: number; length: number }
  /**
   * A whole file of the tree `open` listed, answered by a `bytes` with the
   * same id; the id is from the same count as a `read`'s.
   */
  | { type: "fetch"; id: number; path: string }
  /** A read or fetch no longer wanted. Its `bytes` still comes. */
  | { type: "cancel"; id: number }
  /** A key pressed in the frame that the document did not use. */
  | { type: "key"; key: NavKey; shift: boolean; repeat: boolean }
  /** The answer to a `raster`: the picture and what it shows, or why there is none. */
  | { type: "rastered"; id: number; result: RasterResult }
  /** The answer to a `replace`. `ok` false: this session cannot. `kept`: it can, but the document before is still the one shown (this one cannot be read, or a newer one superseded it). */
  | { type: "replaced"; call: number; ok: boolean; kept?: true }
  /** The answer to a `sniff`: the format the file's bytes, name and type give, null for none. */
  | { type: "sniffed"; call: number; format: BuiltinFormat | null }
  /** The answer to a `ping`. */
  | { type: "pong" }
  /** The answer to a `prefetch`; `ok` false: something could not be had. */
  | { type: "prefetched"; ok: boolean };

/** The picture of a `rastered`, as the frame sends it. */
export type RasterResult =
  | { ok: true; bitmap: ImageBitmap; width: number; height: number; page: number; layout?: string; space: RegionSpace; region?: RasterRegion }
  | { ok: false; code: RasterErrorCode };

// ── Checks ───────────────────────────────────────────────────────────────────

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isText = (v: unknown, max = caps.text): v is string => typeof v === "string" && v.length <= max;
const isInt = (v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): v is number => Number.isSafeInteger(v) && (v as number) >= min && (v as number) <= max;
/** The greatest page number and page count taken: `maxListItems` above `MAX_ITEMS` raises it, one below does not lower it. */
const maxPage = () => Math.max(MAX_ITEMS, caps.items);
/** Not NaN: finite, or infinite (a live stream's duration). */
const isNumber = (v: unknown): v is number => typeof v === "number" && !Number.isNaN(v);
const isFinite = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const isPaperSide = (v: unknown): v is number => isFinite(v) && v > 0 && v <= MAX_PAPER_SIDE;
/** An array of at most `max` entries, none of them a hole (`every`, `map` and `filter` skip holes, so what they check would pass). */
function isList(v: unknown, max = caps.items): v is unknown[] {
  if (!Array.isArray(v) || v.length > max) return false;
  for (let i = 0; i < v.length; i++) if (!(i in v)) return false;
  return true;
}
const oneOf = <T extends string>(v: unknown, values: readonly T[]): v is T => typeof v === "string" && (values as readonly string[]).includes(v);
/** A key the host may use as an object key or in a message key: a plain word, not one of Object's. */
const isWord = (v: unknown): v is string => typeof v === "string" && /^[a-z_]{1,64}$/.test(v) && !["__proto__", "constructor", "prototype"].includes(v);
/** A key of the `info` figures: a word in camel case (`sizeX`, `nonManifoldEdges`), not a name an object already has. */
const isInfoKey = (v: unknown): v is string => typeof v === "string" && /^[a-zA-Z]{1,64}$/.test(v) && !(v in Object.prototype);

/** A bitmap within the picture limits (`MAX_PICTURE_EDGE` a side, `MAX_PICTURE_PIXELS` in all); false where the platform has none. */
function isPicture(v: unknown): v is ImageBitmap {
  return (
    typeof ImageBitmap !== "undefined" &&
    v instanceof ImageBitmap &&
    v.width >= 1 &&
    v.height >= 1 &&
    v.width <= MAX_PICTURE_EDGE &&
    v.height <= MAX_PICTURE_EDGE &&
    v.width * v.height <= MAX_PICTURE_PIXELS
  );
}

type Phase = StatusSnapshot["phase"];

/** One check per phase: a phase added to `StatusSnapshot` and not here fails the type check. */
const STATUS_CHECKS: { [P in Phase]: (v: Record<string, unknown>) => StatusSnapshot | null } = {
  loading: (v) => checkProgress("loading", v),
  converting: (v) => checkProgress("converting", v),
  ready: (v) => (v.partial === undefined || typeof v.partial === "boolean" ? { phase: "ready", ...(v.partial && { partial: true }) } : null),
  empty: () => ({ phase: "empty" }),
  password: (v) => (v.wrong === undefined || typeof v.wrong === "boolean" ? { phase: "password", ...(v.wrong && { wrong: true }) } : null),
  error: (v) => (oneOf(v.code, ERROR_CODES) ? { phase: "error", code: v.code } : null),
};

function checkProgress<P extends "loading" | "converting">(phase: P, v: Record<string, unknown>): { phase: P; progress?: number; step?: LoadStep } | null {
  const progress = v.progress === undefined || (isFinite(v.progress) && v.progress >= 0 && v.progress <= 1);
  const step = v.step === undefined || oneOf(v.step, LOAD_STEPS);
  if (!progress || !step) return null;
  return {
    phase,
    ...(v.progress !== undefined && { progress: v.progress as number }),
    ...(v.step !== undefined && { step: v.step as LoadStep }),
  };
}

export function checkStatus(v: unknown): StatusSnapshot | null {
  if (!isObject(v) || typeof v.phase !== "string" || !Object.hasOwn(STATUS_CHECKS, v.phase)) return null;
  return STATUS_CHECKS[v.phase as Phase](v);
}

// A size of -1 is one the archive does not declare (a gzip or xz stream's).
const checkMember = (m: unknown) =>
  isObject(m) && isInt(m.index) && isText(m.name, caps.path) && isFinite(m.uncompressedSize) && m.uncompressedSize >= -1 && typeof m.encrypted === "boolean"
    ? { index: m.index, name: shownName(m.name), uncompressedSize: m.uncompressedSize, encrypted: m.encrypted }
    : null;

/** Each check returns a fresh copy of what it accepted, never the object it was given. */
const CHECKS: { [K in ControllerKey]: (v: unknown) => Snapshots[K] | undefined } = {
  pages(v) {
    if (v === null) return null;
    if (!isObject(v) || !oneOf(v.unit, ["page", "slide"] as const) || !isInt(v.current) || !isInt(v.total)) return undefined;
    // A page past the last is the last.
    if (v.label !== undefined && !isText(v.label)) return undefined;
    if (v.notes !== undefined && !isText(v.notes, MAX_PASSAGE)) return undefined;
    return {
      unit: v.unit,
      current: Math.min(v.current, v.total),
      total: v.total,
      ...(v.label !== undefined && { label: v.label }),
      ...(v.notes !== undefined && { notes: shownPassage(v.notes) }),
      ...(v.more === true && { more: true as const }),
    };
  },
  zoom(v) {
    // Only the maximum may be open: a zoom with no limit.
    if (!isObject(v) || !isFinite(v.scale) || !isFinite(v.min) || !(isFinite(v.max) || v.max === Infinity)) return undefined;
    return { scale: v.scale, min: v.min, max: v.max };
  },
  drag(v) {
    if (!isObject(v) || !oneOf(v.mode, ["pan", "select"] as const) || typeof v.available !== "boolean") return undefined;
    return { mode: v.mode, available: v.available };
  },
  outline(v) {
    if (!isList(v)) return undefined;
    const out: OutlineEntry[] = [];
    for (const e of v) {
      if (!isObject(e) || !isText(e.title) || !isInt(e.page, 1) || !isInt(e.depth, 0, MAX_OUTLINE_DEPTH)) return undefined;
      if (e.offset !== null && !(isFinite(e.offset) && e.offset >= 0 && e.offset <= 1)) return undefined;
      out.push({ title: shownName(e.title), page: e.page, depth: e.depth, offset: e.offset });
    }
    return out;
  },
  layers(v) {
    if (!isObject(v) || !oneOf(v.kind, ["layers", "categories"] as const) || !isList(v.items)) return undefined;
    const items: LayerItem[] = [];
    for (const i of v.items) {
      if (!isObject(i) || !isText(i.id) || !isText(i.name) || !(i.color === "" || isColor(i.color)) || typeof i.visible !== "boolean") return undefined;
      if (!(i.level === undefined || isInt(i.level, 0, 64)) || !(i.locked === undefined || typeof i.locked === "boolean") || !(i.heading === undefined || typeof i.heading === "boolean")) return undefined;
      items.push({
        id: i.id,
        name: shownName(i.name),
        color: i.color as string,
        visible: i.visible,
        ...(i.level !== undefined && { level: i.level }),
        ...(i.locked && { locked: true }),
        ...(i.heading && { heading: true }),
      });
    }
    return { kind: v.kind, items };
  },
  storeys(v) {
    if (!isObject(v) || !isList(v.items)) return undefined;
    const items: StoreyItem[] = [];
    for (const i of v.items) {
      if (!isObject(i) || !isText(i.id) || !isText(i.name) || typeof i.visible !== "boolean") return undefined;
      if (i.elevation !== null && !isFinite(i.elevation)) return undefined;
      items.push({ id: i.id, name: shownName(i.name), elevation: i.elevation, visible: i.visible });
    }
    return { items };
  },
  layouts(v) {
    if (!isObject(v) || !isList(v.items) || !isText(v.current)) return undefined;
    const items: { id: string; name: string; isModel: boolean }[] = [];
    for (const i of v.items) {
      if (!isObject(i) || !isText(i.id) || !isText(i.name) || typeof i.isModel !== "boolean") return undefined;
      items.push({ id: i.id, name: shownName(i.name), isModel: i.isModel });
    }
    return { items, current: v.current };
  },
  ground: (v) => (oneOf(v, ["light", "dark"] as const) ? v : undefined),
  selection(v) {
    if (v === null) return null;
    if (!isObject(v) || !isText(v.name) || !isText(v.category)) return undefined;
    const out: Selection = { name: shownName(v.name), category: shownName(v.category) };
    if (isText(v.storey)) out.storey = shownName(v.storey);
    if (v.globalId !== undefined) {
      if (!isText(v.globalId)) return undefined;
      out.globalId = shownName(v.globalId);
    }
    if (v.details !== undefined) {
      const details = checkDetails(v.details);
      if (details === undefined) return undefined;
      out.details = details;
    }
    return out;
  },
  info(v) {
    if (!isObject(v)) return undefined;
    const entries = Object.entries(v);
    if (entries.length > 64) return undefined;
    const out: Record<string, number> = {};
    for (const [k, n] of entries) {
      if (!isInfoKey(k) || !isFinite(n)) return undefined;
      out[k] = n;
    }
    return out;
  },
  find(v) {
    if (!isObject(v) || !isText(v.query, MAX_FIND_QUERY) || !isInt(v.count) || !isInt(v.current, -1) || v.current >= v.count || typeof v.capped !== "boolean") return undefined;
    if (v.searching !== undefined && typeof v.searching !== "boolean") return undefined;
    return { query: v.query, count: v.count, current: v.current, capped: v.capped, ...(v.searching !== undefined && { searching: v.searching }) };
  },
  comments(v) {
    if (v === null) return null;
    if (!isObject(v) || !isList(v.items, caps.items) || !(v.open === null || isText(v.open)) || typeof v.reading !== "boolean" || typeof v.capped !== "boolean") return undefined;
    let room = caps.items;
    const answer = (r: unknown) => (isObject(r) && isText(r.author) && isText(r.date) && isText(r.text) ? { author: shownName(r.author), date: shownName(r.date), text: plain(r.text) } : null);
    const items: DocumentComment[] = [];
    for (const n of v.items) {
      if (!isObject(n) || !isText(n.id) || !isInt(n.page, 1) || !isInfoKey(n.type) || !isList(n.replies) || !(n.file === undefined || isText(n.file)) || !(n.resolved === undefined || n.resolved === true)) return undefined;
      const own = answer(n);
      const area = n.area === null ? null : isObject(n.area) ? checkRects([n.area])?.[0] : undefined;
      room -= n.replies.length;
      if (!own || area === undefined || room < 0) return undefined;
      const replies = n.replies.map(answer);
      if (replies.some((r) => r === null)) return undefined;
      items.push({ id: n.id, page: n.page, type: n.type, ...own, ...(n.file !== undefined && { file: shownName(n.file) }), ...(n.resolved === true && { resolved: true }), area, replies: replies as CommentReply[] });
    }
    if ([v.ask, v.asked].some((b) => b !== undefined && typeof b !== "boolean")) return undefined;
    return { items, open: v.open, reading: v.reading, capped: v.capped, ...(v.ask === true && { ask: true }), ...(v.asked === true && { asked: true }) };
  },
  warnings(v) {
    if (!isList(v, caps.warnings)) return undefined;
    const out: Warning[] = [];
    for (const w of v) {
      if (!isObject(w) || !isWord(w.key) || !isInt(w.count)) return undefined;
      if (w.names === undefined) {
        out.push({ key: w.key, count: w.count });
        continue;
      }
      if (!isList(w.names, WARNINGS.maxNames) || !w.names.every((n) => isText(n, WARNINGS.maxName))) return undefined;
      out.push({ key: w.key, count: w.count, names: (w.names as string[]).map(shownName) });
    }
    return out;
  },
  archive(v) {
    if (!isObject(v) || !isList(v.members)) return undefined;
    const members: ArchiveSnapshot["members"][number][] = [];
    for (const m of v.members) {
      const c = checkMember(m);
      if (!c) return undefined;
      members.push(c);
    }
    if (v.opening !== null && !isInt(v.opening)) return undefined;
    let opened: ArchiveSnapshot["opened"] = null;
    if (v.opened !== null) {
      const o = v.opened;
      const member = isObject(o) ? checkMember(o.member) : null;
      if (!isObject(o) || !member || !isText(o.name, caps.path) || !(o.format === null || isText(o.format, 64)) || !isInt(o.session, 1)) return undefined;
      opened = { member, name: shownName(o.name), format: o.format, session: o.session };
    }
    let refused: ArchiveSnapshot["refused"] = null;
    if (v.refused !== null) {
      if (!isObject(v.refused) || !oneOf(v.refused.key, ARCHIVE_REFUSALS)) return undefined;
      refused = { key: v.refused.key };
    }
    if (v.total !== undefined && !isInt(v.total, members.length)) return undefined;
    if (v.of !== undefined && !oneOf(v.of, ["invoice", "pdf"] as const)) return undefined;
    return { members, ...(v.total !== undefined && { total: v.total }), opening: v.opening, opened, refused, ...(v.of !== undefined && { of: v.of }) };
  },
  attachments(v) {
    if (!isObject(v) || !isList(v.items, caps.items) || typeof v.capped !== "boolean" || !(v.opening === null || isInt(v.opening))) return undefined;
    const items: Snapshots["attachments"]["items"][number][] = [];
    for (const f of v.items) {
      if (!isObject(f) || !isInt(f.id) || !isText(f.name, caps.path) || !(f.size === undefined || (isFinite(f.size) && f.size >= 0))) return undefined;
      items.push({ id: f.id, name: shownName(f.name), ...(f.size !== undefined && { size: f.size }) });
    }
    let failed: Snapshots["attachments"]["failed"] = null;
    if (v.failed !== null) {
      if (!isObject(v.failed) || !isInt(v.failed.id) || !oneOf(v.failed.key, ATTACHMENT_FAILURES)) return undefined;
      failed = { id: v.failed.id, key: v.failed.key };
    }
    return { items, capped: v.capped, opening: v.opening, failed };
  },
  media(v) {
    if (!isObject(v) || !oneOf(v.kind, ["video", "audio"] as const)) return undefined;
    const flags = ["paused", "ended", "muted", "waiting", "blocked"] as const;
    if (!flags.every((f) => typeof v[f] === "boolean")) return undefined;
    const seconds = (n: unknown) => isFinite(n) && n >= 0;
    if (!seconds(v.currentTime) || !seconds(v.buffered) || !(isNumber(v.duration) && v.duration >= 0)) return undefined;
    if (!isFinite(v.volume) || v.volume < 0 || v.volume > 1 || !isFinite(v.rate) || v.rate <= 0 || v.rate > 16) return undefined;
    return {
      kind: v.kind,
      paused: v.paused as boolean,
      ended: v.ended as boolean,
      currentTime: v.currentTime as number,
      duration: v.duration,
      buffered: v.buffered as number,
      volume: v.volume,
      muted: v.muted as boolean,
      rate: v.rate,
      waiting: v.waiting as boolean,
      blocked: v.blocked as boolean,
    };
  },
  sheets(v) {
    if (!isObject(v) || !isList(v.items) || !isInt(v.current)) return undefined;
    const items: SheetItem[] = [];
    for (const i of v.items) {
      if (!isObject(i) || !isInt(i.index) || !isText(i.name) || !(i.color === undefined || (typeof i.color === "string" && /^#[0-9a-f]{6}$/i.test(i.color)))) return undefined;
      items.push({ index: i.index, name: shownName(i.name), ...(i.hidden === true && { hidden: true as const }), ...(i.color !== undefined && { color: i.color as string }) });
    }
    const s = v.selected;
    if (s === undefined) return { items, current: v.current };
    if (!isObject(s) || !isText(s.range, MAX_RANGE) || !isText(s.text, MAX_PASSAGE) || !(s.formula === undefined || isText(s.formula, MAX_PASSAGE)) || typeof s.copies !== "boolean") return undefined;
    const selected = { range: s.range, text: shownPassage(s.text), ...(s.formula !== undefined && { formula: shownPassage(s.formula) }), copies: s.copies };
    return { items, current: v.current, selected };
  },
  pictures(v) {
    if (!isObject(v) || !isInt(v.count, 0, maxPage()) || !oneOf(v.space, REGION_SPACES)) return undefined;
    // The host puts these in a stylesheet: numbers, one pair a page.
    const isPaper = (list: unknown): list is [number, number][] => isList(list, caps.items) && list.every((p) => Array.isArray(p) && p.length === 2 && isPaperSide(p[0]) && isPaperSide(p[1]));
    const pairs = (list: [number, number][]) => list.map(([w, h]) => [w, h] as const);
    const { paper, printed } = v;
    if (paper !== undefined && !(isPaper(paper) && paper.length === v.count)) return undefined;
    if (printed !== undefined && !isPaper(printed)) return undefined;
    return { count: v.count, space: v.space, ...(paper && { paper: pairs(paper) }), ...(printed && { printed: pairs(printed) }) };
  },
  viewport(v) {
    if (v === null) return null;
    if (!isObject(v) || !oneOf(v.space, REGION_SPACES) || !isInt(v.page, 1, maxPage()) || !(v.layout === undefined || isText(v.layout))) return undefined;
    if (!regionMatches(v.space, v.region)) return undefined;
    const region = v.region === undefined ? undefined : checkRegion(v.region, v.space);
    // Only a rectangle or a camera has a region; "frame" has none, and no viewport to follow.
    if (!region) return undefined;
    return { space: v.space, page: v.page, ...(v.layout !== undefined && { layout: v.layout }), region };
  },
  highlights(v) {
    if (!isObject(v) || !isList(v.items, caps.highlights) || !(v.current === null || isText(v.current))) return undefined;
    const items: Snapshots["highlights"]["items"][number][] = [];
    for (const i of v.items) {
      if (!isObject(i) || !isText(i.id) || !oneOf(i.state, ["pending", "shown", "missing"] as const)) return undefined;
      if (!(i.page === null || isInt(i.page, 1, maxPage())) || !isList(i.rects, MAX_HIGHLIGHT_RECTS)) return undefined;
      const rects = checkRects(i.rects);
      if (!rects) return undefined;
      items.push({ id: i.id, state: i.state, page: i.page, rects });
    }
    return { items, current: v.current };
  },
};

/** Every controller the frame reports: the keys of `CHECKS`, which has one per `Snapshots` key. */
export const CONTROLLER_KEYS = Object.keys(CHECKS) as ControllerKey[];

/** Boxes in fractions of a page, each within it, or null. */
function checkRects(v: unknown[]): Region[] | null {
  const out: Region[] = [];
  for (const r of v) {
    if (!isObject(r) || ![r.x, r.y, r.width, r.height].every((n) => isFinite(n) && n >= 0 && n <= 1)) return null;
    out.push({ x: r.x as number, y: r.y as number, width: r.width as number, height: r.height as number });
  }
  return out;
}

/**
 * The highlights the frame takes from `open`: each well formed, with an id;
 * one that is not is left out. Boxes are clipped to the page where they are
 * drawn (`createHighlights`).
 */
export function checkHighlights(v: unknown): FrameHighlight[] | undefined {
  if (!isList(v, caps.highlights)) return undefined;
  const out: FrameHighlight[] = [];
  for (const h of v) {
    if (!isObject(h) || !isText(h.id)) continue;
    if (h.color !== undefined && !isColor(h.color)) continue;
    if (h.label !== undefined && !isText(h.label)) continue;
    if (h.page !== undefined && !isInt(h.page, 1, maxPage())) continue;
    const common = { id: h.id, ...(h.color !== undefined && { color: h.color as string }), ...(h.label !== undefined && { label: h.label as string }) };
    if (typeof h.text === "string") {
      if (!isText(h.text, MAX_HIGHLIGHT_TEXT)) continue;
      out.push({ ...common, text: h.text, ...(h.page !== undefined && { page: h.page as number }) });
      continue;
    }
    if (h.page === undefined || !isList(h.rects, MAX_HIGHLIGHT_RECTS)) continue;
    const rects: Region[] = [];
    for (const r of h.rects) if (isObject(r) && [r.x, r.y, r.width, r.height].every(isFinite)) rects.push({ x: r.x as number, y: r.y as number, width: r.width as number, height: r.height as number });
    out.push({ ...common, page: h.page as number, rects });
  }
  return out;
}

/**
 * Warnings cut to what the host takes (`maxWarnings` and `WARNINGS`), as the
 * frame sends them: a drawing can name more files or entity types, or longer
 * ones, and one value past a limit would drop every controller of the message.
 */
export function fitWarnings(list: readonly Warning[]): Warning[] {
  const clip = (s: string) => clipText(s, WARNINGS.maxName);
  return list.slice(0, caps.warnings).map((w) => (w.names ? { ...w, names: w.names.slice(0, WARNINGS.maxNames).map(clip) } : w));
}

/**
 * A snapshot cut to what the host takes, as the frame sends it: a document's
 * names (page labels, outline titles, layers, storeys, layouts, sheets, the selection) are
 * cut to `maxTextChars`, an item whose id is longer is left out (it could not
 * be named back), and lists to `maxListItems`. One value past a limit would
 * drop every controller of the message.
 */
export function fitSnapshot<K extends ControllerKey>(key: K, value: Snapshots[K]): Snapshots[K] {
  const name = (s: string) => clipText(s, caps.text);
  const named = <T extends { id: string; name: string }>(items: readonly T[]) =>
    items
      .filter((i) => i.id.length <= caps.text)
      .slice(0, caps.items)
      .map((i) => ({ ...i, name: name(i.name) }));
  const v = value as Snapshots[ControllerKey];
  let out: unknown = v;
  switch (key) {
    case "warnings":
      out = fitWarnings(v as Snapshots["warnings"]);
      break;
    case "comments":
      out = v === null ? null : fitComments(v as CommentsState);
      break;
    case "pages": {
      const p = v as Snapshots["pages"];
      out = p && { ...p, ...(p.label !== undefined && { label: name(p.label) }), ...(p.notes !== undefined && { notes: clipText(p.notes, MAX_PASSAGE) }) };
      break;
    }
    case "outline":
      out = (v as Snapshots["outline"]).slice(0, caps.items).map((e) => ({ ...e, title: name(e.title), depth: Math.min(e.depth, MAX_OUTLINE_DEPTH) }));
      break;
    case "layers": {
      const l = v as Snapshots["layers"];
      out = { ...l, items: named(l.items) };
      break;
    }
    case "storeys":
      out = { items: named((v as Snapshots["storeys"]).items) };
      break;
    case "pictures": {
      const { paper, printed, ...rest } = v as Snapshots["pictures"];
      const count = Math.min(rest.count, maxPage());
      const whole = printed?.slice(0, caps.items).filter(([w, h]) => isPaperSide(w) && isPaperSide(h));
      // A list cut would not be one of each page, and a side the host refuses is no paper: without it, pages are printed as pictures.
      const fits = paper && paper.length === count && count <= caps.items && paper.every(([w, h]) => isPaperSide(w) && isPaperSide(h));
      out = { ...rest, count, ...(fits && { paper }), ...(whole && { printed: whole }) };
      break;
    }
    case "archive": {
      const a = v as Snapshots["archive"];
      const path = (s: string) => clipText(s, caps.path);
      const member = (m: ArchiveSnapshot["members"][number]) => ({ ...m, name: path(m.name) });
      out = {
        ...a,
        members: a.members.slice(0, caps.items).map(member),
        ...(a.members.length > caps.items && { total: a.members.length }),
        opened: a.opened && { ...a.opened, member: member(a.opened.member), name: path(a.opened.name) },
      };
      break;
    }
    case "layouts": {
      const l = v as Snapshots["layouts"];
      out = { items: named(l.items), current: l.current.length <= caps.text ? l.current : "" };
      break;
    }
    case "highlights": {
      const h = v as Snapshots["highlights"];
      out = { ...h, items: h.items.slice(0, caps.highlights) };
      break;
    }
    case "attachments": {
      const a = v as Snapshots["attachments"];
      const items = a.items.slice(0, caps.items).map((f) => ({ ...f, name: clipText(f.name, caps.path) }));
      out = { ...a, items, capped: a.capped || a.items.length > caps.items };
      break;
    }
    case "sheets": {
      const s = v as Snapshots["sheets"];
      const cell = s.selected;
      const cut = (text: string) => clipText(text, MAX_PASSAGE);
      const selected = cell && { ...cell, text: cut(cell.text), ...(cell.formula !== undefined && { formula: cut(cell.formula) }) };
      out = { ...s, items: s.items.slice(0, caps.items).map((i) => ({ ...i, name: name(i.name) })), ...(selected && { selected }) };
      break;
    }
    case "selection": {
      const s = v as Snapshots["selection"];
      out = s && {
        ...s,
        name: name(s.name),
        category: name(s.category),
        ...(s.storey !== undefined && { storey: name(s.storey) }),
        ...(s.globalId !== undefined && { globalId: name(s.globalId) }),
        ...(s.details !== undefined && { details: fitDetails(s.details) }),
      };
      break;
    }
  }
  return out as Snapshots[K];
}

/**
 * What an IFC selection says of its element, checked: every string within
 * `maxTextChars` (and shown as the document's names are), at most
 * `maxListItems` entries in all its sets. Undefined for what does not have the shape.
 */
function checkDetails(v: unknown): Selection["details"] | undefined {
  if (v === "waiting" || v === "unavailable") return v;
  if (!isObject(v) || typeof v.truncated !== "boolean" || !isList(v.materials) || !isList(v.sets)) return undefined;
  let kind: ElementDetails["type"] = null;
  if (v.type !== null) {
    if (!isObject(v.type) || !isText(v.type.class) || !isText(v.type.name)) return undefined;
    kind = { class: shownName(v.type.class), name: shownName(v.type.name) };
  }
  const materials: string[] = [];
  for (const m of v.materials) {
    if (!isText(m)) return undefined;
    materials.push(shownName(m));
  }
  const sets: PropertySet[] = [];
  let room = caps.items;
  for (const s of v.sets) {
    if (!isObject(s) || !isText(s.name) || typeof s.quantities !== "boolean" || typeof s.fromType !== "boolean" || !isList(s.items)) return undefined;
    room -= s.items.length;
    if (room < 0) return undefined;
    const items: PropertyEntry[] = [];
    for (const i of s.items) {
      if (!isObject(i) || !isText(i.name) || !isText(i.value) || !isText(i.unit)) return undefined;
      items.push({ name: shownName(i.name), value: shownName(i.value), unit: shownName(i.unit) });
    }
    sets.push({ name: shownName(s.name), quantities: s.quantities, fromType: s.fromType, items });
  }
  return { type: kind, materials, sets, truncated: v.truncated };
}

/** The list of comments, its strings and its replies cut to what the host takes. */
function fitComments(state: CommentsState): CommentsState {
  const text = (s: string) => clipText(s, caps.text);
  const said = <T extends CommentReply>(r: T) => ({ ...r, author: text(r.author), date: text(r.date), text: text(r.text) });
  let room = caps.items;
  let cut = state.capped || state.items.length > caps.items;
  const items = state.items.slice(0, caps.items).map((n) => {
    const replies = n.replies.slice(0, room);
    room -= replies.length;
    if (replies.length < n.replies.length) cut = true;
    return { ...said(n), type: n.type.slice(0, 64), ...(n.file !== undefined && { file: text(n.file) }), replies: replies.map(said) };
  });
  return { ...state, items, capped: cut };
}

/** What an IFC selection says of its element, cut to what the host takes (see `checkDetails`); `truncated` when entries are left out. */
function fitDetails(d: NonNullable<Selection["details"]>): NonNullable<Selection["details"]> {
  if (typeof d === "string") return d;
  const text = (s: string) => clipText(s, caps.text);
  let room = caps.items;
  let cut = d.truncated;
  const sets: PropertySet[] = [];
  for (const s of d.sets.slice(0, caps.items)) {
    const items = s.items.slice(0, Math.max(room, 0)).map((i) => ({ name: text(i.name), value: text(i.value), unit: text(i.unit) }));
    cut ||= items.length < s.items.length;
    room -= items.length;
    sets.push({ name: text(s.name), quantities: s.quantities, fromType: s.fromType, items });
  }
  cut ||= sets.length < d.sets.length || d.materials.length > caps.items;
  return {
    type: d.type && { class: text(d.type.class), name: text(d.type.name) },
    materials: d.materials.slice(0, caps.items).map(text),
    sets,
    truncated: cut,
  };
}

/** The value of `key` if it has the shape that controller's store has, else undefined. */
export function checkSnapshot<K extends ControllerKey>(key: K, v: unknown): Snapshots[K] | undefined {
  return (CHECKS[key] as (v: unknown) => Snapshots[K] | undefined)(v);
}

export function checkStatics(v: unknown): Statics | null {
  if (!isObject(v)) return null;
  const out: Statics = {};
  if (v.pages !== undefined) {
    const p = v.pages;
    if (!isObject(p) || typeof p.goTo !== "boolean" || typeof p.label !== "boolean" || typeof p.step !== "boolean") return null;
    out.pages = { goTo: p.goTo, label: p.label, step: p.step };
  }
  if (v.ground !== undefined) {
    const g = v.ground;
    if (!isObject(g) || !isColor(g.light) || !isColor(g.dark)) return null;
    out.ground = { light: g.light, dark: g.dark };
  }
  if (v.comments !== undefined) {
    if (!isObject(v.comments) || typeof v.comments.known !== "boolean") return null;
    out.comments = { known: v.comments.known };
  }
  return out;
}

/**
 * A frame message, checked whole, or null. A `controllers` message with a key
 * the protocol does not have, or a value that does not check, is null.
 * `limits`: the per-field limits of the session (`capsOf`), the defaults when
 * not given. `scanned`: the message's `scan`, when it was done already.
 */
export function checkFrameMessage(v: unknown, limits?: Caps, scanned?: Scan): FrameMessage | null {
  let message: FrameMessage | null = null;
  const outer = caps;
  if (limits) caps = limits;
  try {
    if (isObject(v) && typeof v.type === "string" && Object.hasOwn(FRAME_CHECKS, v.type)) message = FRAME_CHECKS[v.type as FrameMessage["type"]](v);
    return message;
  } finally {
    caps = outer;
    release(v, message, scanned);
  }
}

/** Platform objects a frame can transfer into a message, that hold memory or a channel until closed. */
const CLOSABLE = ["ImageBitmap", "MessagePort", "VideoFrame", "AudioData"] as const;

/** What a message holds: see `scan`. */
export interface Scan {
  /** Approximate size: 8 for each value, the length of each string and key, the byte length of each buffer. */
  bytes: number;
  /** Objects and arrays (a string or a number is none). */
  items: number;
  /** What the message costs: `WORK_PER_MESSAGE`, 1 for each of `items` and 1 for each `BYTES_PER_WORK` of `bytes`. */
  work: number;
  /** The platform objects that hold memory or a channel until closed (`CLOSABLE`), wherever they are. */
  closable: { close(): void }[];
  /** The kind of the first object the protocol never sends (`ImageData`, a `Date`...), null for none. */
  foreign: string | null;
  /** The work went past `maxWork`: `bytes`, `items` and `work` are what had been counted by then. */
  over: boolean;
}

/** An object of this or of another realm's `Object.prototype`, or of none. */
function isPlain(v: object): boolean {
  const proto = Object.getPrototypeOf(v) as object | null;
  return proto === null || Object.getPrototypeOf(proto) === null;
}

/**
 * One walk over a message the frame sent, without cycles or depth to trip on
 * (iterative, each object once): its cost, and the objects to close. Past
 * `maxWork`, or at an object the protocol never sends, nothing more is counted
 * and the walk only goes on to find what is to close.
 */
export function scan(data: unknown, maxWork = Infinity): Scan {
  const global = globalThis as Record<string, unknown>;
  const classes = CLOSABLE.flatMap((name) => (typeof global[name] === "function" ? [global[name] as new () => { close(): void }] : []));
  const out: Scan = { bytes: 0, items: 0, work: WORK_PER_MESSAGE, closable: [], foreign: null, over: WORK_PER_MESSAGE > maxWork };
  const refused = () => out.over || out.foreign !== null;
  const seen = new Set<object>();
  // The buffers counted already: a view weighs its whole buffer, once however many views and buffers name it.
  const buffers = new Set<object>();
  const todo: object[] = [];
  /** Adds to what the message costs, unless it is refused already. */
  const count = (bytes: number, items = 0) => {
    if (refused()) return;
    out.bytes += bytes;
    out.items += items;
    out.work += items + bytes / BYTES_PER_WORK;
    out.over = out.work > maxWork;
  };
  const buffer = (b: ArrayBufferLike) => {
    if (buffers.has(b)) return;
    buffers.add(b);
    count(b.byteLength);
  };
  // An object counts when it is queued, so a long list of them is past the budget before it is walked.
  const visit = (x: unknown) => {
    const isNew = typeof x === "object" && x !== null && !seen.has(x);
    let bytes = 8;
    if (typeof x === "string") bytes += x.length;
    else if (typeof x === "bigint" && !refused()) bytes += Math.ceil(x.toString(16).length / 2);
    count(bytes, isNew ? 1 : 0);
    if (isNew) {
      seen.add(x);
      todo.push(x);
    }
  };
  visit(data);
  while (todo.length > 0) {
    const v = todo.pop()!;
    if (classes.some((c) => v instanceof c)) out.closable.push(v as { close(): void });
    else if (v instanceof Map)
      for (const [k, x] of v) {
        visit(k);
        visit(x);
      }
    else if (v instanceof Set) for (const x of v) visit(x);
    else if (ArrayBuffer.isView(v)) buffer(v.buffer);
    // By tag: `instanceof` misses a buffer of another realm.
    else if (/ (Shared)?ArrayBuffer\]$/.test(Object.prototype.toString.call(v))) buffer(v as ArrayBuffer);
    else if (typeof Blob === "function" && v instanceof Blob) count(v.size);
    // An array's indexes are no keys to count; and `for in` skips the holes of a sparse one with a length of billions.
    else if (Array.isArray(v)) for (const i in v) visit((v as unknown as Record<string, unknown>)[i]);
    else {
      if (!isPlain(v) && !refused()) out.foreign = Object.prototype.toString.call(v).slice(8, -1);
      // Its own properties too: what is to close may hang from them.
      for (const k of Object.keys(v)) {
        count(k.length);
        visit((v as Record<string, unknown>)[k]);
      }
    }
  }
  return out;
}

/**
 * Closes what the frame transferred along and `message` does not keep, wherever
 * it is in `data`: the only one kept is the picture of a `rastered` that was
 * accepted. `scanned`: the `scan` of `data`, when it was done already.
 */
export function release(data: unknown, message: FrameMessage | null, scanned: Scan = scan(data)): void {
  const kept = message?.type === "rastered" && message.result.ok ? message.result.bitmap : null;
  for (const v of scanned.closable) if (v !== kept) v.close();
}

/** One check per message type: a type added to `FrameMessage` and not here fails the type check. */
const FRAME_CHECKS: { [T in FrameMessage["type"]]: (v: Record<string, unknown>) => Extract<FrameMessage, { type: T }> | null } = {
  ready(v) {
    if (!isInt(v.protocol)) return null;
    if (v.formats !== null && !isList(v.formats, BUILTIN_ORDER.length)) return null;
    const formats = v.formats === null ? null : v.formats.filter((f): f is BuiltinFormat => oneOf(f, BUILTIN_ORDER));
    if (v.policy === null) return { type: "ready", protocol: v.protocol, policy: null, formats };
    const policy = checkPolicy(v.policy);
    return policy ? { type: "ready", protocol: v.protocol, policy, formats } : null;
  },
  status(v) {
    const status = checkStatus(v.status);
    return isInt(v.session) && status ? { type: "status", session: v.session, status } : null;
  },
  controllers(v) {
    if (!isInt(v.session) || !isObject(v.values)) return null;
    const statics = checkStatics(v.statics);
    if (!statics) return null;
    const values: Partial<Snapshots> = {};
    for (const [key, value] of Object.entries(v.values)) {
      if (!oneOf(key, CONTROLLER_KEYS)) return null;
      const checked = checkSnapshot(key, value);
      if (checked === undefined) return null;
      (values as Record<string, unknown>)[key] = checked;
    }
    return { type: "controllers", session: v.session, values, statics };
  },
  state(v) {
    if (!isInt(v.session) || !oneOf(v.key, CONTROLLER_KEYS)) return null;
    const value = checkSnapshot(v.key, v.value);
    return value === undefined ? null : { type: "state", session: v.session, key: v.key, value };
  },
  done: (v) => (isInt(v.call) && typeof v.ok === "boolean" ? { type: "done", call: v.call, ok: v.ok } : null),
  link: (v) => (isText(v.url, caps.url) ? { type: "link", url: v.url } : null),
  // By tag: `instanceof` misses a buffer of another realm.
  save: (v) => (isText(v.name, caps.path) && Object.prototype.toString.call(v.data) === "[object ArrayBuffer]" ? { type: "save", name: v.name, data: v.data as ArrayBuffer, ...(v.of === "pdf" && { of: v.of }) } : null),
  findkey: () => ({ type: "findkey" }),
  // Shapes only: whether a read is within the file and the limits is the host's to judge.
  read: (v) => (isInt(v.id) && isInt(v.generation) && isInt(v.offset) && isInt(v.length) ? { type: "read", id: v.id, generation: v.generation, offset: v.offset, length: v.length } : null),
  fetch: (v) => (isInt(v.id) && isText(v.path, caps.path) ? { type: "fetch", id: v.id, path: v.path } : null),
  cancel: (v) => (isInt(v.id) ? { type: "cancel", id: v.id } : null),
  key: (v) => (oneOf(v.key, NAV_KEYS) && typeof v.shift === "boolean" && typeof v.repeat === "boolean" ? { type: "key", key: v.key, shift: v.shift, repeat: v.repeat } : null),
  replaced: (v) => (isInt(v.call) && typeof v.ok === "boolean" && (v.kept === undefined || v.kept === true) ? { type: "replaced", call: v.call, ok: v.ok, ...(v.kept && { kept: true }) } : null),
  sniffed: (v) => (isInt(v.call) && (v.format === null || oneOf(v.format, BUILTIN_ORDER)) ? { type: "sniffed", call: v.call, format: v.format } : null),
  pong: () => ({ type: "pong" }),
  prefetched: (v) => (typeof v.ok === "boolean" ? { type: "prefetched", ok: v.ok } : null),
  rastered: (v) => (isInt(v.id) ? { type: "rastered", id: v.id, result: checkRasterResult(v.result) } : null),
};

/**
 * A picture the frame sent, or the failure it stands for: one that is not
 * well formed (a bitmap that is none, past the limits, of another size than
 * it says) is a "failed", and `release` closes it. The page of the host that
 * asked checks the rest: its space, the size it asked for.
 */
function checkRasterResult(v: unknown): RasterResult {
  const fail: RasterResult = { ok: false, code: "failed" };
  if (!isObject(v)) return fail;
  if (v.ok === false) return isRasterErrorCode(v.code) ? { ok: false, code: v.code } : fail;
  if (v.ok !== true || !isPicture(v.bitmap)) return fail;
  const { bitmap } = v;
  if (v.width !== bitmap.width || v.height !== bitmap.height || !isInt(v.page, 1, maxPage()) || !oneOf(v.space, REGION_SPACES)) return fail;
  if (!(v.layout === undefined || isText(v.layout))) return fail;
  let region: RasterRegion | undefined;
  if (v.space !== "frame") {
    if (!regionMatches(v.space, v.region)) return fail;
    region = checkRegion(v.region, v.space);
    if (!region) return fail;
  } else if (v.region !== undefined) return fail;
  return {
    ok: true,
    bitmap,
    width: bitmap.width,
    height: bitmap.height,
    page: v.page,
    ...(v.layout !== undefined && { layout: v.layout }),
    space: v.space,
    ...(region && { region }),
  };
}

/** Lists of short words without markup: what a policy's sources look like. */
function checkPolicy(v: unknown): FramePolicy | null {
  if (!isObject(v)) return null;
  const out: Partial<FramePolicy> = {};
  for (const key of ["script", "connect", "img", "media"] as const) {
    const list = v[key];
    if (!isList(list, 64) || !list.every((s) => isText(s, 256) && /^[\x21-\x7e]+$/.test(s))) return null;
    out[key] = [...(list as string[])];
  }
  return out as FramePolicy;
}

/**
 * Whether the host may open or fetch `url` for the frame: an absolute
 * http(s) URL without credentials (`https://bank.example@evil.example` is
 * refused, as `safeTarget` refuses it). Relative URLs are refused, as the
 * frame has no base the host shares.
 */
export function linkTarget(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.username || parsed.password) return null;
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.href : null;
  } catch {
    return null;
  }
}

/** A link the host may follow for the frame: `linkTarget`'s, or a `mailto:` with an address. Never a source. */
export function followTarget(url: string): string | null {
  const web = linkTarget(url);
  if (web) return web;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "mailto:" && parsed.pathname ? parsed.href : null;
  } catch {
    return null;
  }
}

// ── The frame's checks of what the host sends ────────────────────────────────

const num = (v: unknown) => (isFinite(v) ? v : undefined);
const colors = (v: unknown) => (isObject(v) && isColor(v.light) && isColor(v.dark) ? { light: v.light, dark: v.dark } : undefined);
const ground = (v: unknown) => (oneOf(v, ["light", "dark"] as const) ? v : undefined);

/** Drops `undefined` values, so that a plugin's defaults apply. */
function defined<T extends Record<string, unknown>>(o: T): T {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;
}

function checkSniffOptions(sniff: Record<string, unknown>): NonNullable<FrameOptions["sniff"]> {
  return defined({
    timeoutMs: typeof sniff.timeoutMs === "number" && Number.isFinite(sniff.timeoutMs) && sniff.timeoutMs >= 0 ? sniff.timeoutMs : undefined,
    bytes: typeof sniff.bytes === "number" && Number.isSafeInteger(sniff.bytes) && sniff.bytes >= 0 ? sniff.bytes : undefined,
  });
}

/**
 * The text options as `textMatcher` takes them: the kinds it knows, and the
 * extensions that are among those kinds'. What it would throw for is dropped,
 * so that a frame never fails on what it was sent; an `extensions` list that
 * is wrong in every entry stays empty (nothing is claimed by name).
 */
function checkTextOptions(text: Record<string, unknown>): NonNullable<FrameOptions["text"]> {
  const kinds = isList(text.kinds, 16) ? [...new Set(text.kinds.filter((k): k is TextKind => typeof k === "string" && Object.hasOwn(TEXT_KINDS, k)))] : undefined;
  const fits = (e: unknown): e is string => {
    if (typeof e !== "string" || e.length > 64) return false;
    try {
      textMatcher({ ...(kinds && { kinds }), extensions: [e] });
      return true;
    } catch {
      return false;
    }
  };
  const extensions = isList(text.extensions, 1024) ? [...new Set(text.extensions.filter(fits).map((e) => e.toLowerCase()))] : undefined;
  return defined({ kinds, extensions });
}

const isString = (v: unknown): v is string => typeof v === "string";

/** One address, or a list of them without what is not one. */
const checkFontUrl = (url: unknown) => (isString(url) ? url : isList(url, 16) ? url.filter(isString) : undefined);

/** The options the PDF and the Office views share. */
const checkPageOptions = (o: Record<string, unknown>) => ({
  fonts: isObject(o.fonts) ? defined({ url: checkFontUrl(o.fonts.url), timeoutMs: num(o.fonts.timeoutMs) }) : undefined,
  minZoom: num(o.minZoom),
  maxZoom: num(o.maxZoom),
  drag: oneOf(o.drag, ["pan", "select"] as const) ? o.drag : undefined,
  prerenderMargin: typeof o.prerenderMargin === "string" && /^\d{1,4}(px|%)$/.test(o.prerenderMargin) ? o.prerenderMargin : undefined,
  pageMaxPixels: num(o.pageMaxPixels),
  detailMaxPixels: num(o.detailMaxPixels),
  outlineMaxDepth: num(o.outlineMaxDepth),
  outlineMaxEntries: num(o.outlineMaxEntries),
  maxFindHits: num(o.maxFindHits),
});

/** The options the frame will use: known keys of the right type, the rest dropped. */
export function checkOptions(v: unknown): FrameOptions {
  const out: FrameOptions = {};
  const { pdf, office, image, cad, ifc, step, model, invoice, dicom, archive, conversion, media, sniff, limits, text } = isObject(v) ? v : {};
  if (isObject(dicom))
    out.dicom = defined({
      maxBytes: num(dicom.maxBytes),
      maxInflatedBytes: num(dicom.maxInflatedBytes),
      maxFrameBytes: num(dicom.maxFrameBytes),
      maxElements: num(dicom.maxElements),
      maxTags: num(dicom.maxTags),
      timeoutMs: num(dicom.timeoutMs),
    });
  if (isObject(invoice))
    out.invoice = defined({
      maxBytes: num(invoice.maxBytes),
      maxMemoryBytes: num(invoice.maxMemoryBytes),
      timeoutMs: num(invoice.timeoutMs),
      save: typeof invoice.save === "boolean" ? invoice.save : undefined,
    });
  if (isObject(text)) out.text = checkTextOptions(text);
  const locale = isObject(v) ? v.locale : undefined;
  if (typeof locale === "string" && /^[A-Za-z0-9_-]{1,35}$/.test(locale)) out.locale = locale;
  if (isObject(pdf))
    out.pdf = defined({
      ...checkPageOptions(pdf),
      comments: typeof pdf.comments === "boolean" ? pdf.comments : undefined,
      maxComments: num(pdf.maxComments),
      maxKeptPictureBytes: num(pdf.maxKeptPictureBytes),
      attachments: typeof pdf.attachments === "boolean" ? pdf.attachments : undefined,
      maxAttachments: num(pdf.maxAttachments),
      maxAttachmentBytes: num(pdf.maxAttachmentBytes),
    });
  if (isObject(office))
    out.office = defined({
      ...checkPageOptions(office),
      maxExtractedBytes: num(office.maxExtractedBytes),
      maxArchiveEntries: num(office.maxArchiveEntries),
      maxPartBytes: num(office.maxPartBytes),
      maxPages: num(office.maxPages),
      maxSheetCells: num(office.maxSheetCells),
      comments: typeof office.comments === "boolean" ? office.comments : undefined,
      maxComments: num(office.maxComments),
      maxCommentBytes: num(office.maxCommentBytes),
      timeoutMs: num(office.timeoutMs),
    });
  if (isObject(image))
    out.image = defined({
      minScale: num(image.minScale),
      maxScale: num(image.maxScale),
      wheelStep: num(image.wheelStep),
      wheel: oneOf(image.wheel, WHEELS) ? image.wheel : undefined,
      detailDelayMs: num(image.detailDelayMs),
      detailMargin: num(image.detailMargin),
      detailMaxPixels: num(image.detailMaxPixels),
      maxDecodeBytes: num(image.maxDecodeBytes),
    });
  if (isObject(cad))
    out.cad = defined({
      arrowKeys: oneOf(cad.arrowKeys, ARROW_KEYS) ? cad.arrowKeys : undefined,
      keyboard: typeof cad.keyboard === "boolean" ? cad.keyboard : undefined,
      wheel: oneOf(cad.wheel, WHEELS) ? cad.wheel : undefined,
      ground: ground(cad.ground),
      colors: colors(cad.colors),
      timeoutMs: num(cad.timeoutMs),
      maxPrimitives: num(cad.maxPrimitives),
      maxDecompressedBytes: num(cad.maxDecompressedBytes),
      maxEntities: num(cad.maxEntities),
      maxFindHits: num(cad.maxFindHits),
      lineweights: oneOf(cad.lineweights, ["drawing", "always", "never"] as const) ? cad.lineweights : undefined,
      monochrome: typeof cad.monochrome === "boolean" ? cad.monochrome : undefined,
    });
  if (isObject(ifc))
    out.ifc = defined({
      arrowKeys: oneOf(ifc.arrowKeys, ARROW_KEYS) ? ifc.arrowKeys : undefined,
      keyboard: typeof ifc.keyboard === "boolean" ? ifc.keyboard : undefined,
      wheel: oneOf(ifc.wheel, WHEELS) ? ifc.wheel : undefined,
      ground: ground(ifc.ground),
      colors: colors(ifc.colors),
      highlight: isColor(ifc.highlight) ? ifc.highlight : undefined,
      timeoutMs: num(ifc.timeoutMs),
      maxTriangles: num(ifc.maxTriangles),
      maxPropertyBytes: num(ifc.maxPropertyBytes),
    });
  if (isObject(step))
    out.step = defined({
      arrowKeys: oneOf(step.arrowKeys, ARROW_KEYS) ? step.arrowKeys : undefined,
      keyboard: typeof step.keyboard === "boolean" ? step.keyboard : undefined,
      wheel: oneOf(step.wheel, WHEELS) ? step.wheel : undefined,
      ground: ground(step.ground),
      colors: colors(step.colors),
      highlight: isColor(step.highlight) ? step.highlight : undefined,
      timeoutMs: num(step.timeoutMs),
      maxTriangles: num(step.maxTriangles),
      maxParts: num(step.maxParts),
    });
  if (isObject(model))
    out.model = defined({
      arrowKeys: oneOf(model.arrowKeys, ARROW_KEYS) ? model.arrowKeys : undefined,
      keyboard: typeof model.keyboard === "boolean" ? model.keyboard : undefined,
      wheel: oneOf(model.wheel, WHEELS) ? model.wheel : undefined,
      surface: num(model.surface),
      zUp: typeof model.zUp === "boolean" ? model.zUp : undefined,
      timeoutMs: num(model.timeoutMs),
      maxTriangles: num(model.maxTriangles),
      maxPoints: num(model.maxPoints),
      maxBufferBytes: num(model.maxBufferBytes),
      maxTextureBytes: num(model.maxTextureBytes),
      maxTextureSize: num(model.maxTextureSize),
      maxTextures: num(model.maxTextures),
    });
  if (isObject(archive))
    out.archive = defined({
      maxExtractedBytes: num(archive.maxExtractedBytes),
      maxMembers: num(archive.maxMembers),
    });
  if (isObject(conversion)) {
    const which = ["exav", "external"] as const;
    const c = conversion.converter;
    // One word, or one per converted format: the others are dropped.
    const converter = oneOf(c, which)
      ? c
      : isObject(c)
        ? Object.fromEntries(CONVERTED_FORMATS.filter((f) => oneOf(c[f], which)).map((f) => [f, c[f] as (typeof which)[number]]))
        : undefined;
    // A package name the asset manifest lists, or a path or an http(s) URL.
    const external = conversion.externalConverter;
    const externalConverter =
      typeof external === "string" &&
      (/^(@[a-z0-9._-]{1,64}\/)?[a-z0-9._-]{1,64}$/.test(external) || /^(\.{0,2}\/|https?:\/\/)[^\s\u0000-\u001f\u007f]{1,500}$/.test(external))
        ? external
        : undefined;
    out.conversion = defined({ timeoutMs: num(conversion.timeoutMs), maxMemory: num(conversion.maxMemory), converter, externalConverter });
  }
  if (isObject(media)) out.media = defined({ controls: oneOf(media.controls, ["native", "none"] as const) ? media.controls : undefined });
  if (isObject(sniff)) out.sniff = checkSniffOptions(sniff);
  if (isObject(limits)) {
    const whole = (n: unknown) => (typeof n === "number" && Number.isSafeInteger(n) && n >= 0 ? n : undefined);
    out.limits = defined({ maxExtractedBytes: whole(limits.maxExtractedBytes), maxMembers: whole(limits.maxMembers), maxCompressionRatio: whole(limits.maxCompressionRatio) });
  }
  return out;
}

/** The first message the frame takes: an `open`, checked, or null. */
export function checkOpen(v: unknown, known: readonly BuiltinFormat[]): OpenMessage | null {
  if (!isObject(v) || v.type !== "open" || !isObject(v.file) || !isList(v.formats, 64)) return null;
  const source = checkSource(v.source);
  if (!source) return null;
  const formats = v.formats.filter((f): f is BuiltinFormat => oneOf(f, known));
  const f = v.file;
  if (!isText(f.name, caps.path) || !isText(f.type, 256) || !isText(f.path, caps.path)) return null;
  const format = f.format === null ? null : oneOf(f.format, known) ? f.format : undefined;
  if (format === undefined) return null;
  const tree = v.tree === undefined ? undefined : checkTree(v.tree);
  if (tree === null) return null;
  const highlights = checkHighlights(v.highlights);
  return {
    type: "open",
    formats,
    file: { name: f.name, type: f.type, path: f.path, format },
    source,
    ...(tree ? { tree } : {}),
    options: checkOptions(v.options),
    theme: checkTheme(v.theme),
    ...(highlights && { highlights }),
    ...(isText(v.focusHighlight) && { focusHighlight: v.focusHighlight }),
  };
}

function checkTree(v: unknown): { path: string; paths: string[] } | null {
  if (!isObject(v) || !isText(v.path, caps.path) || !isList(v.paths, TREE.maxPaths)) return null;
  const paths: string[] = [];
  for (const p of v.paths) {
    if (!isText(p, caps.path)) return null;
    paths.push(p);
  }
  return { path: v.path, paths };
}

function checkSource(v: unknown): OpenSource | null {
  if (!isObject(v)) return null;
  switch (v.kind) {
    case "blob":
      return v.blob instanceof Blob ? { kind: "blob", blob: v.blob } : null;
    case "url": {
      const url = isText(v.url, caps.url) ? linkTarget(v.url) : null;
      return url ? { kind: "url", url } : null;
    }
    case "ranges":
      return isInt(v.size, 1) && v.head instanceof ArrayBuffer && v.head.byteLength === Math.min(v.size, READS.head)
        ? { kind: "ranges", size: v.size, head: v.head }
        : null;
    default:
      return null;
  }
}

export function checkBytes(v: unknown): BytesMessage | null {
  if (!isObject(v) || v.type !== "bytes" || !isInt(v.id)) return null;
  if (v.data instanceof ArrayBuffer) return { type: "bytes", id: v.id, data: v.data };
  return oneOf(v.error, BYTES_ERRORS) ?{ type: "bytes", id: v.id, error: v.error } : null;
}

export function checkCommand(v: unknown): CommandMessage | null {
  if (!isObject(v) || v.type !== "command" || !isInt(v.call) || !isInt(v.session) || !isText(v.action, 32) || !isList(v.args, 4)) return null;
  if (!oneOf(v.target, COMMAND_TARGETS)) return null;
  return { type: "command", call: v.call, session: v.session, target: v.target, action: v.action, args: v.args };
}

export function checkThemeMessage(v: unknown): ThemeMessage | null {
  return isObject(v) && v.type === "theme" ? { type: "theme", theme: checkTheme(v.theme) } : null;
}

/** A `raster`: a page and well-formed options; sizes are checked against the limits where the picture is drawn. */
export function checkRaster(v: unknown): RasterMessage | null {
  if (!isObject(v) || v.type !== "raster" || !isInt(v.id) || !isInt(v.session) || !isInt(v.page, 1)) return null;
  const options = checkRasterOptions(v.options);
  return options ? { type: "raster", id: v.id, session: v.session, page: v.page, options } : null;
}

/**
 * The id of a message that claims to be a `raster` but is not one `checkRaster`
 * takes, or null: the frame still owes it an answer.
 */
export function refusedRasterId(v: unknown): number | null {
  return isObject(v) && v.type === "raster" && isInt(v.id) && !checkRaster(v) ? v.id : null;
}

export function checkUnraster(v: unknown): UnrasterMessage | null {
  return isObject(v) && v.type === "unraster" && isInt(v.id) ? { type: "unraster", id: v.id } : null;
}

export function checkPrefetch(v: unknown, known: readonly BuiltinFormat[]): PrefetchMessage | null {
  if (!isObject(v) || v.type !== "prefetch" || !isList(v.formats, 64)) return null;
  return { type: "prefetch", formats: v.formats.filter((f): f is BuiltinFormat => oneOf(f, known)), options: checkOptions(v.options) };
}

export function checkPing(v: unknown): PingMessage | null {
  return isObject(v) && v.type === "ping" ? { type: "ping" } : null;
}

export function checkWatch(v: unknown): WatchMessage | null {
  if (!isObject(v) || (v.type !== "watch" && v.type !== "unwatch") || !isInt(v.session) || !oneOf(v.key, WATCHED_KEYS)) return null;
  return { type: v.type, session: v.session, key: v.key };
}

/** Whether a message is an `open` that `checkOpen` does not take: the host still waits for the file to show. */
export function isRefusedOpen(v: unknown, known: readonly BuiltinFormat[]): boolean {
  return isObject(v) && v.type === "open" && !checkOpen(v, known);
}

/** The call of a message that is a `replace` `checkReplace` does not take, or null: the host still waits for its answer. */
export function refusedReplaceCall(v: unknown, known: readonly BuiltinFormat[]): number | null {
  return isObject(v) && v.type === "replace" && isInt(v.call) && !checkReplace(v, known) ? v.call : null;
}

/** A `replace`, its file and source checked as an `open`'s are. */
export function checkReplace(v: unknown, known: readonly BuiltinFormat[]): ReplaceMessage | null {
  if (!isObject(v) || v.type !== "replace" || !isInt(v.call) || !isInt(v.generation, 1) || !isObject(v.file)) return null;
  const source = checkSource(v.source);
  const f = v.file;
  if (!source || !isText(f.name, caps.path) || !isText(f.type, 256) || !isText(f.path, caps.path)) return null;
  const format = f.format === null ? null : oneOf(f.format, known) ? f.format : undefined;
  if (format === undefined) return null;
  return { type: "replace", call: v.call, generation: v.generation, file: { name: f.name, type: f.type, path: f.path, format }, source };
}

/** A `sniff`, checked, or null. */
export function checkSniff(v: unknown, known: readonly BuiltinFormat[]): SniffMessage | null {
  if (!isObject(v) || v.type !== "sniff" || !isInt(v.call) || !isList(v.formats, 64) || !isObject(v.file) || !isObject(v.source)) return null;
  const f = v.file;
  if (!isText(f.name, caps.path) || !isText(f.type, 256) || !isText(f.path, caps.path)) return null;
  const s = v.source;
  let source: SniffMessage["source"];
  if (s.kind === "head" && s.head instanceof ArrayBuffer && isInt(s.size, s.head.byteLength)) source = { kind: "head", head: s.head, size: s.size };
  else if (s.kind === "url" && isText(s.url, caps.url) && linkTarget(s.url)) source = { kind: "url", url: linkTarget(s.url)! };
  else return null;
  const formats = v.formats.filter((x): x is BuiltinFormat => oneOf(x, known));
  return {
    type: "sniff",
    call: v.call,
    formats,
    file: { name: f.name, type: f.type, path: f.path },
    source,
    sniff: isObject(v.sniff) ? checkSniffOptions(v.sniff) : {},
    ...(isObject(v.text) && { text: checkTextOptions(v.text) }),
  };
}
