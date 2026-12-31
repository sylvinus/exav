/**
 * The frame app: one file, in a sandboxed iframe, driven by the host page
 * over a MessagePort (`../protocol.ts`). Built into `dist/frame/app/` by
 * `scripts/build-frame.mjs`, with every worker as a classic script and every
 * engine's files beside it, so that nothing is fetched from another origin.
 */
import { archive } from "../../archive/index.js";
// The plugins alone: `cad/index.ts` also re-exports the engine.
import { dwg, dxf } from "../../cad/plugin.js";
import { BUILTIN_ORDER } from "../../core/formats.js";
import { prefetchFormats } from "../../core/prefetch.js";
import { createOfficer, createSniffer } from "../../core/sniff-engine.js";
import type { BuiltinFormat, BuiltinPlugin, Controllers, Session, Status } from "../../core/types.js";
import { setSaver } from "../../core/save.js";
import { createViewer } from "../../core/viewer.js";
import { ifc } from "../../ifc/index.js";
import { step } from "../../step/index.js";
import { dicom } from "../../dicom/index.js";
import { invoice } from "../../invoice/index.js";
import { image } from "../../image/index.js";
import { audio, video } from "../../media/index.js";
import { gltf, obj, ply, stl, threemf } from "../../model/index.js";
import {
  coreldraw,
  csv,
  doc,
  docx,
  freehand,
  keynote,
  numbers,
  odg,
  odp,
  ods,
  odt,
  pages,
  pagemaker,
  ppt,
  pptx,
  publisher,
  quarkxpress,
  rtf,
  visio,
  wpg,
  xls,
  xlsx,
  zonerdraw,
} from "../../office/index.js";
import { pdf } from "../../pdf/index.js";
import { text } from "../../text/index.js";
import type { FileSource, ViewerFile } from "../../core/types.js";
import { FRAME_FORMATS_META, pluginFormats } from "../engines.js";
import { readPolicy } from "../policy.js";
import type { FrameTheme } from "../../core/theme.js";
import { asRasterError, RasterError } from "../../core/pictures.js";
import { MAX_FIND_QUERY } from "../../core/highlights.js";
import { isFindKey } from "../../core/keys.js";
import { scrolls } from "../../core/scrolls.js";
import { builtinTranslate, languageDirection, languageLoaded, loadLanguage, wordsSettled } from "../../core/messages.js";
import { passwordForm } from "../../core/password-form.js";
import {
  checkBytes,
  checkCommand,
  checkHighlights,
  checkOpen,
  checkPing,
  checkPrefetch,
  checkRaster,
  checkReplace,
  checkSniff,
  checkThemeMessage,
  checkUnraster,
  capsOf,
  checkFieldLimits,
  checkWatch,
  CONTROLLER_KEYS,
  fitSnapshot,
  HELLO,
  hostMessageType,
  isRefusedOpen,
  NAV_KEYS,
  PROTOCOL,
  refusedRasterId,
  useCaps,
  refusedReplaceCall,
  WATCHED_KEYS,
  type ArchiveSnapshot,
  type CommandMessage,
  type CommandName,
  type ControllerKey,
  type HostMessageType,
  type WatchedKey,
  type WatchMessage,
  type RasterMessage,
  type RasterResult,
  type ReplaceMessage,
  type ErrorCode,
  type FrameMessage,
  type FrameOptions,
  type NavKey,
  type OpenSource,
  type Snapshots,
  type Statics,
  type StatusSnapshot,
} from "../protocol.js";
import { portRanges, type PortRanges } from "./ranges.js";
import { sniffed } from "./sniff.js";
import { portTree, type PortTree } from "./tree.js";
import { installWorkers } from "./workers.js";

const base = new URL("./", import.meta.url);
installWorkers(base);

let port: MessagePort | null = null;
const post = (m: FrameMessage) => port?.postMessage(m);

// Engines open links with `window.open`, which the sandbox refuses: the host
// is asked instead, and decides.
window.open = (url?: string | URL) => {
  if (url !== undefined) post({ type: "link", url: String(url) });
  return null;
};

// The sandbox refuses downloads too: the host saves the file.
setSaver((name, bytes, of) => {
  const data = bytes.slice().buffer;
  port?.postMessage({ type: "save", name, data, ...(of && { of }) } satisfies FrameMessage, [data]);
});

// Engines copy with `navigator.clipboard.writeText`, which Chromium refuses
// under the frame's policy (the spreadsheet's selected cells on Ctrl+C): the
// text goes through the copy the user's key press starts instead, as a
// selection's would.
if (navigator.clipboard) {
  Object.defineProperty(navigator.clipboard, "writeText", {
    value: (text: string) =>
      new Promise<void>((resolve, reject) => {
        const onCopy = (e: ClipboardEvent) => {
          e.clipboardData?.setData("text/plain", text);
          e.preventDefault();
        };
        document.addEventListener("copy", onCopy);
        let copied = false;
        try {
          copied = document.execCommand("copy");
        } finally {
          document.removeEventListener("copy", onCopy);
        }
        if (copied) resolve();
        else reject(new DOMException("the browser refused the copy", "NotAllowedError"));
      }),
  });
}

function plugins(formats: readonly BuiltinFormat[], o: FrameOptions, source?: OpenSource): BuiltinPlugin<any>[] {
  const office = { ...o.office, fonts: { ...o.office?.fonts, latinUrl: new URL("./fonts/", base).href } };
  const make: Record<BuiltinFormat, () => BuiltinPlugin<any>> = {
    pdf: () => pdf({ ...o.pdf, fonts: { ...o.pdf?.fonts, latinUrl: new URL("./fonts/", base).href } }),
    // An image given by URL is shown without CORS: its pixels stay unreadable here.
    image: () => image({ ...o.image, wasmDecoders: true,...(source?.kind === "url" && { crossOrigin: null }) }),
    dwg: () => dwg({ ...o.cad, fontsUrl: new URL("./fonts/", base).href }),
    dxf: () => dxf({ ...o.cad, fontsUrl: new URL("./fonts/", base).href }),
    video: () => video(o.media),
    audio: () => audio(o.media),
    ifc: () => ifc(o.ifc),
    step: () => step(o.step),
    stl: () => stl(o.model),
    obj: () => obj(o.model),
    ply: () => ply(o.model),
    gltf: () => gltf(o.model),
    "3mf": () => threemf(o.model),
    docx: () => docx(office),
    xlsx: () => xlsx(office),
    pptx: () => pptx(office),
    csv: () => csv(office),
    rtf: () => rtf(o.conversion),
    doc: () => doc(o.conversion),
    odt: () => odt(o.conversion),
    pages: () => pages(o.conversion),
    ppt: () => ppt(o.conversion),
    odp: () => odp(o.conversion),
    keynote: () => keynote(o.conversion),
    xls: () => xls(o.conversion),
    ods: () => ods(o.conversion),
    numbers: () => numbers(o.conversion),
    odg: () => odg(o.conversion),
    visio: () => visio(o.conversion),
    coreldraw: () => coreldraw(o.conversion),
    publisher: () => publisher(o.conversion),
    pagemaker: () => pagemaker(o.conversion),
    freehand: () => freehand(o.conversion),
    quarkxpress: () => quarkxpress(o.conversion),
    zonerdraw: () => zonerdraw(o.conversion),
    wpg: () => wpg(o.conversion),
    text: () => text(o.text),
    invoice: () => invoice(o.invoice),
    dicom: () => dicom(o.dicom),
    archive: () => archive(o.archive),
  };
  // A converted file is shown as a PDF, an XLSX, a PPTX or a DOCX: their plugins too.
  return pluginFormats(formats, o.conversion?.externalConverter !== undefined).map((f) => make[f]());
}

/**
 * The formats this frame was published for (`formats` of the Vite
 * plugin), or null for all of them: its files for the others are not here.
 */
const shipped = (() => {
  const list = document.querySelector(`meta[name="${FRAME_FORMATS_META}"]`)?.getAttribute("content");
  return list && list !== "*" ? new Set(list.split(",")) : null;
})();

function statusOf(s: Status): StatusSnapshot {
  // The frame's plugins are the package's own: their codes are the built-in ones.
  // A plugin's `label` and an error's `message` stay here, as text from the frame is not shown by the host.
  switch (s.phase) {
    case "error":
      return { phase: "error", code: s.error.code as ErrorCode };
    case "password":
      // Asked here (`askPassword`): the host is only told of it.
      return { phase: "password", ...(s.wrong && { wrong: true }) };
    case "loading":
    case "converting":
      return { phase: s.phase, ...(s.progress !== undefined && { progress: s.progress }), ...(s.step !== undefined && { step: s.step }) };
    default:
      return s;
  }
}

// ── Sessions: the file's, and each archive member's ──────────────────────────

interface Relay {
  id: number;
  session: Session;
  stop: () => void;
}

const sessions = new Map<number, Session>();
/** The member each archive session shows, by the archive session's number. */
const members = new Map<number, Relay>();
let nextSession = 1;

/** Stops following a member, and the members it showed in turn. */
function drop(relay: Relay) {
  relay.stop();
  sessions.delete(relay.id);
  findKeys.delete(relay.id);
  const inner = members.get(relay.id);
  members.delete(relay.id);
  if (inner) drop(inner);
}

/** Plain data only: whatever else a store holds stays here. */
function snapshot<K extends ControllerKey>(key: K, value: unknown, from: number): Snapshots[K] {
  if (key === "highlights") {
    // The host has the labels, colours and quotes: they are its own.
    const h = value as ReturnType<NonNullable<Controllers["highlights"]>["get"]>;
    const out: Snapshots["highlights"] = { items: h.items.map(({ id, state, page, rects }) => ({ id, state, page, rects })), current: h.current };
    return fitSnapshot("highlights", out) as Snapshots[K];
  }
  if (key !== "archive") return fitSnapshot(key, value as Snapshots[K]);
  const a = value as ReturnType<NonNullable<Controllers["archive"]>["get"]>;
  let relay = members.get(from);
  if (relay && relay.session !== a.opened?.session) {
    drop(relay);
    relay = undefined;
  }
  let opened: ArchiveSnapshot["opened"] = null;
  if (a.opened) {
    if (!relay) {
      const r: Relay = { id: nextSession++, session: a.opened.session, stop: () => {} };
      members.set(from, r);
      // Once this snapshot is posted: the host learns the number from it.
      queueMicrotask(() => members.get(from) === r && start(r));
      relay = r;
    }
    const m = a.opened.member;
    opened = {
      member: { index: m.index, name: m.name, uncompressedSize: m.uncompressedSize, encrypted: m.encrypted },
      name: a.opened.file.name,
      format: a.opened.session.format,
      session: relay.id,
    };
  }
  const out: ArchiveSnapshot = {
    members: a.members.map((m) => ({ index: m.index, name: m.name, uncompressedSize: m.uncompressedSize, encrypted: m.encrypted })),
    opening: a.opening,
    opened,
    refused: a.refused,
    ...(a.of && { of: a.of }),
  };
  return fitSnapshot("archive", out) as Snapshots[K];
}

/** Follows or stops following a store the host asked for, by session (`WatchMessage`). */
const watchers = new Map<number, (type: WatchMessage["type"], key: WatchedKey) => void>();

function start(relay: Relay) {
  const { id, session } = relay;
  sessions.set(id, session);
  let stores: (() => void)[] = [];
  let controllers: Controllers = {};
  /** The stores the host watches, with the stop of the subscription to each (null while the session has none). */
  const watched = new Map<WatchedKey, (() => void) | null>();
  const follow = (key: WatchedKey) => {
    const store = controllers[key];
    if (!store) return;
    watched.set(
      key,
      store.subscribe((v) => post({ type: "state", session: id, key, value: snapshot(key, v, id) })),
    );
    // After the subscription, which is what starts the work: this is the value the host reads first.
    post({ type: "state", session: id, key, value: snapshot(key, store.get(), id) });
  };
  const wire = (c: Controllers) => {
    for (const stop of stores) stop();
    stores = [];
    for (const key of watched.keys()) {
      watched.get(key)?.();
      watched.set(key, null);
    }
    controllers = c;
    c.comments?.localize?.(words, locale);
    c.page?.localize(words, locale);
    // An invoice publishes its packed files only while one is open.
    const member = c.archive ? undefined : members.get(id);
    if (member) {
      members.delete(id);
      drop(member);
    }
    const values: Partial<Snapshots> = {};
    for (const key of CONTROLLER_KEYS) {
      const store = c[key];
      if (!store) continue;
      // A watched store is not read until the host asks: its value is null until then.
      if ((WATCHED_KEYS as readonly ControllerKey[]).includes(key)) {
        (values as Record<string, unknown>)[key] = null;
        continue;
      }
      (values as Record<string, unknown>)[key] = snapshot(key, store.get(), id);
      stores.push(store.subscribe((v) => post({ type: "state", session: id, key, value: snapshot(key, v, id) })));
    }
    const statics: Statics = {
      ...(c.pages && { pages: { goTo: !!c.pages.goTo, label: !!c.pages.goToLabel, step: !!c.pages.next && !!c.pages.prev } }),
      ...(c.ground && { ground: { ...c.ground.colors } }),
      ...(c.comments?.known && { comments: { known: true } }),
    };
    post({ type: "controllers", session: id, values, statics });
    // The new stores of what the host still watches.
    for (const key of [...watched.keys()]) follow(key);
  };
  watchers.set(id, (type, key) => {
    if (type === "unwatch") {
      watched.get(key)?.();
      watched.delete(key);
    } else if (!watched.has(key)) {
      watched.set(key, null);
      follow(key);
    }
  });
  let asking: ReturnType<typeof askPassword> = null;
  localizers.set(id, () => {
    asking?.localize();
    controllers.comments?.localize?.(words, locale);
    controllers.page?.localize(words, locale);
  });
  const stopStatus = session.status.subscribe((s) => {
    post({ type: "status", session: id, status: statusOf(s) });
    asking?.remove();
    asking = askPassword(s);
  });
  const stopControllers = session.controllers.subscribe(wire);
  post({ type: "status", session: id, status: statusOf(session.status.get()) });
  wire(session.controllers.get());
  // A status already `password` when the session is first followed.
  asking ??= askPassword(session.status.get());
  relay.stop = () => {
    asking?.remove();
    stopStatus();
    stopControllers();
    for (const stop of stores) stop();
    for (const stop of watched.values()) stop?.();
    watched.clear();
    watchers.delete(id);
    localizers.delete(id);
  };
}

// ── Commands from the host ───────────────────────────────────────────────────

const isInt = (v: unknown): v is number => Number.isSafeInteger(v);
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/** The sessions whose find box the host's UI answers Ctrl+F with (`find.takeKey`). */
const findKeys = new Set<number>();

/** What the frame does for each command (`COMMANDS`): a command added there and not here fails the type check. Arguments are the host's, so each is checked. */
const COMMAND_HANDLERS: { [N in CommandName]: (c: Controllers, a: unknown, b: unknown, session: number) => void | boolean | Promise<void | boolean> } = {
  "pages.goTo": (c, a) => {
    if (isInt(a)) c.pages?.goTo?.(a);
  },
  "pages.goToLabel": (c, a) => (typeof a === "string" ? c.pages?.goToLabel?.(a) : undefined),
  "pages.next": (c) => c.pages?.next?.(),
  "pages.prev": (c) => c.pages?.prev?.(),
  "zoom.setScale": (c, a, b) => {
    const anchor = b as { x?: unknown; y?: unknown } | undefined;
    if (!isNum(a) || a <= 0) return;
    if (anchor === undefined) c.zoom?.setScale(a);
    else if (isNum(anchor?.x) && isNum(anchor?.y)) c.zoom?.setScale(a, { x: anchor.x, y: anchor.y });
  },
  "zoom.fit": (c) => c.zoom?.fit(),
  "drag.choose": (c, a) => {
    if (a === "pan" || a === "select") c.drag?.choose(a);
  },
  "outline.goTo": (c, a) => {
    const entry = isInt(a) ? c.outline?.get()[a] : undefined;
    if (entry) c.outline?.goTo(entry);
  },
  "layers.setVisible": (c, a, b) => {
    if (typeof a === "string" && typeof b === "boolean") c.layers?.setVisible(a, b);
  },
  "layers.setAll": (c, a) => {
    if (typeof a === "boolean") c.layers?.setAll(a);
  },
  "storeys.setVisible": (c, a, b) => {
    if (typeof a === "string" && typeof b === "boolean") c.storeys?.setVisible(a, b);
  },
  "storeys.setAll": (c, a) => {
    if (typeof a === "boolean") c.storeys?.setAll(a);
  },
  "layouts.select": async (c, a) => {
    if (typeof a === "string") await c.layouts?.select(a);
  },
  "ground.set": (c, a) => {
    if (a === "light" || a === "dark") c.ground?.set(a);
  },
  "find.setQuery": (c, a) => {
    if (typeof a === "string") c.find?.setQuery(a.slice(0, MAX_FIND_QUERY));
  },
  "find.next": (c) => c.find?.next(),
  "find.prev": (c) => c.find?.prev(),
  "comments.read": (c) => c.comments?.read(),
  "comments.open": (c, a) => {
    if (a === null || typeof a === "string") c.comments?.open(a);
  },
  "find.takeKey": (c, a, _b, session) => {
    if (a === true && c.find) findKeys.add(session);
    else findKeys.delete(session);
  },
  "archive.open": async (c, a) => {
    if (isInt(a)) await c.archive?.open(a);
  },
  "archive.back": (c) => c.archive?.back(),
  "attachments.open": async (c, a) => {
    if (isInt(a)) await c.attachments?.open(a);
  },
  "attachments.save": async (c, a) => {
    if (isInt(a)) await c.attachments?.save(a);
  },
  "media.play": (c) => c.media?.play(),
  "media.pause": (c) => c.media?.pause(),
  "media.seek": (c, a) => {
    if (isNum(a)) c.media?.seek(a);
  },
  "media.setVolume": (c, a) => {
    if (isNum(a)) c.media?.setVolume(a);
  },
  "media.setMuted": (c, a) => {
    if (typeof a === "boolean") c.media?.setMuted(a);
  },
  "media.setRate": (c, a) => {
    if (isNum(a)) c.media?.setRate(a);
  },
  "pictures.forPrint": async (c) => c.pictures?.forPrint?.(),
  "sheets.select": async (c, a) => {
    if (isInt(a)) await c.sheets?.select(a);
  },
  "highlights.goTo": (c, a) => {
    if (typeof a === "string") c.highlights?.goTo(a);
  },
  "highlights.set": (c, a) => {
    const list = checkHighlights(a);
    if (list) c.highlights?.set(list);
  },
};

/** False when the action says it did nothing (`goToLabel` of a page there is not). */
async function run(m: CommandMessage): Promise<boolean> {
  const c = sessions.get(m.session)?.controllers.get();
  if (!c) return true;
  const name = `${m.target}.${m.action}`;
  // An action the frame does not have is ignored.
  if (!Object.hasOwn(COMMAND_HANDLERS, name)) return true;
  return (await COMMAND_HANDLERS[name as CommandName](c, m.args[0], m.args[1], m.session)) !== false;
}

/** The pictures being drawn, by the host's number for each: a request to stop aborts its signal. */
const rasters = new Map<number, AbortController>();

/** A page drawn as a picture, sent to the host, or why not. */
async function raster(m: RasterMessage) {
  const abort = new AbortController();
  rasters.set(m.id, abort);
  const pictures = sessions.get(m.session)?.controllers.get().pictures;
  let result: RasterResult;
  try {
    if (!pictures) throw new RasterError("unsupported", "nothing here is drawn as a picture");
    const r = await pictures.raster(m.page, { ...m.options, signal: abort.signal });
    const { bitmap, ...rest } = r;
    result = { ok: true, bitmap, ...rest };
  } catch (error) {
    const e = asRasterError(error, abort.signal);
    if (e.code === "failed") console.warn("frame: a picture failed", error);
    result = { ok: false, code: e.code };
  }
  rasters.delete(m.id);
  const bitmap = result.ok ? result.bitmap : null;
  if (bitmap && !port) bitmap.close();
  else port?.postMessage({ type: "rastered", id: m.id, result } satisfies FrameMessage, bitmap ? [bitmap] : []);
}

// ── The next document ────────────────────────────────────────────────────────

/** The file's session: the one `replace` acts on. */
let root: Session | null = null;

async function replace(m: ReplaceMessage): Promise<{ ok: boolean; kept?: true }> {
  const live = root;
  if (!live) return { ok: false };
  const s = m.source;
  let source: FileSource;
  let fresh: PortRanges | null = null;
  if (s.kind === "ranges") {
    fresh = portRanges(post, s.size, new Uint8Array(s.head), m.generation);
    ranges.add(fresh);
    source = { ranges: fresh };
  } else source = s.kind === "url" ? { url: s.url } : { blob: s.blob };
  const { name, type, path, format } = m.file;
  const next: ViewerFile = { id: "file", name, type, path, ...(format && { format }), source, ...(around && { tree: around.tree }) };
  const before = [...ranges];
  let ok = false;
  try {
    ok = await live.replace(next);
  } catch (error) {
    console.warn("frame: a replacement failed", error);
  }
  if (!ok || live.file !== next) {
    if (fresh) ranges.delete(fresh);
    return ok ? { ok, kept: true } : { ok };
  }
  // The reads of the document that is gone were cancelled with it; the host forgets its bytes on this answer.
  for (const r of before) if (r !== fresh) ranges.delete(r);
  return { ok };
}

// ── Theme ────────────────────────────────────────────────────────────────────

let themed: readonly string[] = [];

/** The host's values in place of the stylesheet's defaults, on the element they are declared on. */
function applyTheme(theme: FrameTheme) {
  const root = document.getElementById("root")!;
  for (const name of themed) root.style.removeProperty(name);
  themed = Object.keys(theme.tokens);
  for (const [name, value] of Object.entries(theme.tokens)) root.style.setProperty(name, value);
  // As the host's: browsers paint a frame whose scheme differs from its element's on an opaque ground.
  document.documentElement.style.colorScheme = theme.scheme ?? "";
}

// ── A document's password ────────────────────────────────────────────────────

/** The words of what the frame shows itself, in the language the host asked for. */
let words = builtinTranslate();
let locale: string | undefined;
/** By session: sets its words again, once a language that is loaded is there. */
const localizers = new Map<number, () => void>();

/** The question for a document that waits for its password, over the frame's surface; null otherwise. */
function askPassword(s: Status): { remove(): void; localize(): void } | null {
  if (s.phase !== "password" || !s.reply) return null;
  const form = passwordForm(words, !!s.wrong, s.reply);
  const cover = document.createElement("div");
  cover.className = "exav-viewer-status";
  cover.dir = languageDirection(locale);
  // Not seen until its words are there; it has the focus.
  if (!languageLoaded(locale)) {
    cover.dataset.waiting = "";
    void wordsSettled(locale).then(() => delete cover.dataset.waiting);
  }
  cover.append(form.element);
  document.getElementById("root")!.append(cover);
  form.focus();
  return { remove: () => cover.remove(), localize: () => form.localize(words) };
}

// ── Keys the document does not use, handed to the host ───────────────────────

/** Where the user last pressed: the browser scrolls what is under it when nothing has the focus. */
let lastPressed: Element | null = null;
addEventListener("pointerdown", (e) => (lastPressed = e.target instanceof Element ? e.target : null), true);

addEventListener("keydown", (e) => {
  if (!e.defaultPrevented && findKeys.size && isFindKey(e)) {
    e.preventDefault();
    post({ type: "findkey" });
    return;
  }
  if (e.defaultPrevented || e.ctrlKey || e.altKey || e.metaKey || !(NAV_KEYS as readonly string[]).includes(e.key)) return;
  const key = e.key as NavKey;
  const target = e.target instanceof Element && e.target !== document.body ? e.target : lastPressed;
  if (key !== "Escape") {
    // A player's own controls take the arrows.
    if (target instanceof HTMLMediaElement || target?.closest("input, textarea, select, [contenteditable]")) return;
    if (scrolls(target, key)) return;
  }
  post({ type: "key", key, shift: e.shiftKey, repeat: e.repeat });
});

// ── The host ─────────────────────────────────────────────────────────────────

let opened = false;
/** The files read by ranges that are alive: the document shown, and one replacing it. */
const ranges = new Set<PortRanges>();
/** The files around the one shown, when the host listed them. */
let around: PortTree | null = null;

/**
 * What the frame does with each message the host sends (`HostMessage`): a type
 * added there and not here fails the type check. Each handler checks its
 * message and drops one that does not match; a request that is none is still
 * answered where the host waits for the answer.
 */
const HOST_HANDLERS: { [T in HostMessageType]: (data: unknown) => void } = {
  ping(data) {
    if (checkPing(data)) post({ type: "pong" });
  },
  // What a file is, asked before the first is opened and before each next one.
  sniff(data) {
    const sniffing = checkSniff(data, BUILTIN_ORDER);
    if (!sniffing) return;
    void sniffed(sniffing, createSniffer(sniffing.sniff.timeoutMs), shipped, createOfficer(sniffing.sniff.timeoutMs)).then((format) => post({ type: "sniffed", call: sniffing.call, format }));
  },
  open(data) {
    if (!opened) openFile(data);
  },
  bytes(data) {
    const bytes = checkBytes(data);
    // Each file ignores the ids it did not ask for.
    if (!bytes) return;
    for (const r of ranges) r.receive(bytes);
    around?.receive(bytes);
  },
  theme(data) {
    const theme = checkThemeMessage(data);
    if (theme) applyTheme(theme.theme);
  },
  raster(data) {
    const drawing = checkRaster(data);
    if (drawing) return void raster(drawing);
    // A request that is none is still answered: the host waits for it.
    const refused = refusedRasterId(data);
    if (refused !== null) post({ type: "rastered", id: refused, result: { ok: false, code: "invalid" } });
  },
  unraster(data) {
    const undrawing = checkUnraster(data);
    if (undrawing) rasters.get(undrawing.id)?.abort();
  },
  watch: watching,
  unwatch: watching,
  prefetch(data) {
    const asked = checkPrefetch(data, BUILTIN_ORDER);
    if (asked) void prefetch(asked.formats, asked.options);
  },
  replace(data) {
    const replacing = checkReplace(data, BUILTIN_ORDER);
    if (replacing) {
      void replace(replacing).then((answer) => post({ type: "replaced", call: replacing.call, ...answer }));
      return;
    }
    // Likewise a replacement: the host sends no other until this one is answered.
    const unreplaced = refusedReplaceCall(data, BUILTIN_ORDER);
    if (unreplaced !== null) post({ type: "replaced", call: unreplaced, ok: false });
  },
  command(data) {
    const command = checkCommand(data);
    if (!command) return;
    void run(command)
      .catch((error) => (console.warn("frame: a command failed", error), false))
      .then((ok) => post({ type: "done", call: command.call, ok }));
  },
};

/** `Viewer.prefetch` of the host: nothing is shown here. */
async function prefetch(formats: readonly BuiltinFormat[], options: FrameOptions) {
  const wanted = shipped ? formats.filter((f) => shipped.has(f)) : formats;
  const assetBase = new URL("./exav-viewer/", base).href;
  const ok = await prefetchFormats(plugins(wanted, options), wanted, (plugin) => plugin.load(), assetBase);
  // The words of what the frame shows itself.
  const said = await loadLanguage(options.locale ?? navigator.language);
  post({ type: "prefetched", ok: ok && said });
}

function watching(data: unknown) {
  const watch = checkWatch(data);
  if (watch) watchers.get(watch.session)?.(watch.type, watch.key);
}

function receive(data: unknown) {
  const type = hostMessageType(data);
  if (type) HOST_HANDLERS[type](data);
}

/** The first `open`: the file is mounted, its session shown. */
function openFile(data: unknown) {
  const message = checkOpen(data, BUILTIN_ORDER);
  // An open this frame cannot take is still answered: the host shows the file as loading until then.
  if (!message) return void (isRefusedOpen(data, BUILTIN_ORDER) && post({ type: "status", session: 0, status: { phase: "error", code: "file" } }));
  opened = true;
  locale = message.options.locale ?? navigator.language;
  words = builtinTranslate(locale);
  if (!languageLoaded(locale))
    void loadLanguage(locale).then((done) => {
      if (done) for (const localize of localizers.values()) localize();
    });
  applyTheme(message.theme);
  const formats = shipped ? message.formats.filter((f) => shipped.has(f)) : message.formats;
  const viewer = createViewer({
    plugins: plugins(formats, message.options, message.source),
    assetBase: new URL("./exav-viewer/", base).href,
    sniffTimeoutMs: message.options.sniff?.timeoutMs,
    sniffBytes: message.options.sniff?.bytes,
    ...message.options.limits,
  });
  const host = document.getElementById("root")!;
  const { name, type, path, format } = message.file;
  const s = message.source;
  let source: FileSource;
  if (s.kind === "ranges") {
    const first = portRanges(post, s.size, new Uint8Array(s.head));
    ranges.add(first);
    source = { ranges: first };
  } else source = s.kind === "url" ? { url: s.url } : { blob: s.blob };
  if (message.tree) around = portTree(post, message.tree);
  const session = viewer.mount(host, {
    id: "file",
    name,
    type,
    path,
    ...(format && { format }),
    source,
    ...(around && { tree: around.tree }),
    ...(message.highlights && { highlights: message.highlights }),
    ...(message.focusHighlight !== undefined && { focusHighlight: message.focusHighlight }),
  });
  root = session;
  start({ id: 0, session, stop: () => {} });
  addEventListener("resize", () => session.resize());
}

// The port arrives once, from the page that embeds this frame. Any later
// window message is ignored.
addEventListener("message", function hello(e: MessageEvent) {
  const p = e.ports[0];
  if (e.source !== parent || parent === window || (e.data as { type?: unknown } | null)?.type !== HELLO || !p) return;
  removeEventListener("message", hello);
  // The host's limits on what is sent either way, before any message is checked or sent.
  useCaps(capsOf(checkFieldLimits((e.data as { fields?: unknown }).fields)));
  port = p;
  port.onmessage = (m) => receive(m.data);
  // The policy in this page, for the host to check against its own origins.
  // One served as a header alone is not readable here.
  const csp = document.querySelector('meta[http-equiv="Content-Security-Policy" i]')?.getAttribute("content");
  post({ type: "ready", protocol: PROTOCOL, policy: csp ? readPolicy(csp) : null, formats: shipped && ([...shipped] as BuiltinFormat[]) });
});
