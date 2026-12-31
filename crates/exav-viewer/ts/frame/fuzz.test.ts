// Property tests of what the host takes from the sandboxed frame, where a
// hostile document's output meets code the page trusts: the checks of
// `protocol.ts` (shapes, sizes, words, links, pictures) and the host's handler
// (`index.ts`). Valid messages are mutated, and fully random ones are tried.
//
// The default run is short and its seed fixed. For a longer one:
//   EXAV_FUZZ_RUNS=20000 EXAV_FUZZ_SEED=7 npx vitest run ts/frame/fuzz.test.ts
import fc from "fast-check";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import "../test/blob.js";
import { BUILTIN_ORDER } from "../core/formats.js";
import { MAX_HIGHLIGHT_RECTS, MAX_HIGHLIGHT_TEXT, MAX_HIGHLIGHTS } from "../core/highlights.js";
import { shownName } from "../core/names.js";
import { MAX_PICTURE_EDGE, MAX_PICTURE_PIXELS, RASTER_ERROR_CODES } from "../core/pictures.js";
import type { ByteRanges, Session } from "../core/types.js";
import { ARCHIVE_REFUSALS, ATTACHMENT_FAILURES, ERROR_CODES, LOAD_STEPS, REGION_SPACES } from "../core/vocab.js";
import { createSandboxedViewer, HANDLER_FAILED } from "./index.js";
import {
  checkBytes,
  checkCommand,
  checkFrameMessage,
  checkHighlights,
  checkOpen,
  checkOptions,
  checkPing,
  checkRaster,
  checkReplace,
  checkSniff,
  checkSnapshot,
  checkStatus,
  checkThemeMessage,
  checkUnraster,
  checkWatch,
  CONTROLLER_KEYS,
  followTarget,
  type FrameMessage,
  hostMessageType,
  isColor,
  linkTarget,
  MAX_ITEMS,
  MAX_PATH,
  MAX_TEXT,
  MAX_URL,
  NAV_KEYS,
  PROTOCOL,
  READS,
  WARNINGS,
} from "./protocol.js";

// The detection runs in this process (the page has it in a worker; jsdom has none).
vi.mock("../core/sniff-engine.js", async () => {
  const real = await import("../test/sniff.js");
  return { createSniffer: vi.fn(() => real.sniffInWorker), createInspector: vi.fn(() => real.inspectInWorker), createOfficer: vi.fn(() => real.officeInWorker) };
});

const RUNS = Number(process.env.EXAV_FUZZ_RUNS ?? 300);
const SEED = Number(process.env.EXAV_FUZZ_SEED ?? 20260607);
/** A property over the host's whole handler mounts a viewer per case: fewer of them. */
const HOST_RUNS = Math.max(10, Math.floor(RUNS / 5));
const HOST_TIMEOUT = 5000 + HOST_RUNS * 100;
// A longer run takes longer than a test may.
vi.setConfig({ testTimeout: 5000 + RUNS * 20 });
const params =(numRuns = RUNS): fc.Parameters<unknown> => ({ numRuns, seed: SEED, endOnFailure: false });

// ── A bitmap the checks can tell from a plain object ─────────────────────────

class FakeBitmap {
  closed = false;
  constructor(
    readonly width: number,
    readonly height: number,
  ) {}
  close() {
    this.closed = true;
  }
}

beforeEach(() => {
  vi.stubGlobal("ImageBitmap", FakeBitmap);
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(window, "confirm").mockReturnValue(false);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

// ── Values a hostile frame could send ────────────────────────────────────────

const text = (max = 12) => fc.stringMatching(new RegExp(`^[A-Za-z0-9 _.-]{0,${max}}$`));
/** Any text, controls, bidirectional marks and lone surrogates included. */
const wild = (max = 12) => fc.string({ unit: "binary", maxLength: max });
const word = fc.stringMatching(/^[a-z_]{1,16}$/).filter((w) => !["__proto__", "constructor", "prototype"].includes(w));
const int = (min = 0, max = 1_000_000) => fc.integer({ min, max });
const real = (min: number, max: number) => fc.double({ min, max, noNaN: true, noDefaultInfinity: true });
const color = fc.constantFrom("#fff", "#a1b2c3", "rgb(255 0 0)", "transparent", "hsl(10 50% 50%)");
const triple = fc.tuple(real(-1e6, 1e6), real(-1e6, 1e6), real(-1e6, 1e6));
const rect = fc.record({ x: real(-1e6, 1e6), y: real(-1e6, 1e6), width: real(0.001, 1e6), height: real(0.001, 1e6) });
const camera = fc.record(
  {
    position: triple,
    target: triple,
    up: triple,
    projection: fc.oneof(fc.record({ type: fc.constant("perspective"), fov: real(1, 179) }), fc.record({ type: fc.constant("orthographic"), height: real(0.1, 1e6) })),
    aspect: real(0.1, 100),
  },
  { requiredKeys: ["position", "target", "projection", "aspect"] },
);
const fraction = real(0, 1);
const box = fc.record({ x: fraction, y: fraction, width: fraction, height: fraction });
const names = fc.array(text(), { maxLength: 4 });

const HOSTILE_KEYS = ["__proto__", "constructor", "prototype", "toString", "hasOwnProperty", "polluted"];

/** Values that are none of what a field wants, one of each kind a message can carry. */
const hostileValues: (() => unknown)[] = [
  () => NaN,
  () => Infinity,
  () => -Infinity,
  () => -0,
  () => -1,
  () => 0,
  () => 0.5,
  () => 2 ** 31,
  () => 2 ** 32,
  () => 2 ** 53,
  () => -(2 ** 53),
  () => Number.MAX_VALUE,
  () => Number.MIN_VALUE,
  () => null,
  () => undefined,
  () => true,
  () => false,
  () => "",
  () => "__proto__",
  () => "constructor",
  () => "prototype",
  () => "toString",
  () => "x".repeat(MAX_TEXT + 1),
  () => "x".repeat(MAX_URL + 1),
  () => "x".repeat(MAX_PATH + 1),
  () => "x".repeat(MAX_HIGHLIGHT_TEXT + 1),
  () => "x".repeat(300_000),
  () => "a‮b⁦c\u0001d\u0085e f\ud800",
  () => "javascript:alert(1)",
  () => 10n,
  () => Symbol("s"),
  () => () => 1,
  () => [],
  () => [[], {}, null],
  () => new Array(MAX_ITEMS + 1).fill(0),
  () => new Array(MAX_ITEMS + 1).fill({}),
  () => new Array(50),
  () => new Array(3),
  () => [1, , 3],
  () => ["a", , "b"],
  () => [{}, , {}],
  () => ({}),
  () => JSON.parse('{"__proto__":{"polluted":1},"constructor":{"prototype":{"polluted":1}}}'),
  () => Object.assign(Object.create(null), { type: "ready" }),
  () => new Map([[1, 2]]),
  () => new Set([1]),
  () => new Date(0),
  () => new Uint8Array(8),
  () => new ArrayBuffer(8),
  () => new Error("x"),
  () => /x/g,
  () => deep(3000),
  () => new FakeBitmap(1, 1),
  () => new FakeBitmap(0, 5),
  () => new FakeBitmap(MAX_PICTURE_EDGE + 1, 1),
  () => new FakeBitmap(MAX_PICTURE_EDGE, MAX_PICTURE_EDGE),
  () => new FakeBitmap(NaN, 1),
];

function deep(n: number): unknown {
  let v: unknown = [];
  for (let i = 0; i < n; i++) v = { a: [v] };
  return v;
}

const hostile = fc.nat(hostileValues.length - 1).map((i) => hostileValues[i]!());

// ── Valid messages, one arbitrary per message and per controller ─────────────

const snapshots: { [K in (typeof CONTROLLER_KEYS)[number]]: fc.Arbitrary<unknown> } = {
  pages: fc.oneof(
    fc.constant(null),
    int().chain((total) => fc.record({ unit: fc.constantFrom("page", "slide"), current: int(0, total), total: fc.constant(total) })),
  ),
  zoom: fc.record({ scale: real(0.01, 100), min: real(0.01, 1), max: fc.oneof(real(1, 100), fc.constant(Infinity)) }),
  drag: fc.record({ mode: fc.constantFrom("pan", "select"), available: fc.boolean() }),
  outline: fc.array(fc.record({ title: text(), page: int(1), depth: int(0, 64), offset: fc.oneof(fc.constant(null), fraction) }), { maxLength: 6 }),
  layers: fc.record({ kind: fc.constantFrom("layers", "categories"), items: fc.array(fc.record({ id: text(), name: text(), color, visible: fc.boolean() }), { maxLength: 6 }) }),
  storeys: fc.record({ items: fc.array(fc.record({ id: text(), name: text(), elevation: fc.oneof(fc.constant(null), real(-1e4, 1e4)), visible: fc.boolean() }), { maxLength: 6 }) }),
  layouts: fc.record({ items: fc.array(fc.record({ id: text(), name: text(), isModel: fc.boolean() }), { maxLength: 6 }), current: text() }),
  ground: fc.constantFrom("light", "dark"),
  selection: fc.oneof(
    fc.constant(null),
    fc.record(
      {
        name: text(),
        category: text(),
        storey: text(),
        globalId: text(),
        details: fc.oneof(
          fc.constantFrom("waiting", "unavailable"),
          fc.record({
            type: fc.oneof(fc.constant(null), fc.record({ class: text(), name: text() })),
            materials: names,
            sets: fc.array(
              fc.record({ name: text(), quantities: fc.boolean(), fromType: fc.boolean(), items: fc.array(fc.record({ name: text(), value: text(), unit: text() }), { maxLength: 4 }) }),
              { maxLength: 4 },
            ),
            truncated: fc.boolean(),
          }),
        ),
      },
      { requiredKeys: ["name", "category"] },
    ),
  ),
  info: fc.dictionary(fc.stringMatching(/^[a-zA-Z]{1,12}$/).filter((k) => !(k in Object.prototype)), real(-1e9, 1e9), { maxKeys: 6 }),
  comments: fc.oneof(
    fc.constant(null),
    fc.record({
      items: fc.array(
        fc.record(
          {
            id: text(),
            page: int(1),
            type: fc.constantFrom("Text", "Highlight"),
            author: text(),
            date: text(),
            // As the frame says a comment's text: with no space at its ends.
            text: text().map((s) => s.trim()),
            file: text(),
            area: fc.constant(null),
            replies: fc.array(fc.record({ author: text(), date: text(), text: text().map((s) => s.trim()) }), { maxLength: 3 }),
          },
          { requiredKeys: ["id", "page", "type", "author", "date", "text", "area", "replies"] },
        ),
        { maxLength: 6 },
      ),
      open: fc.oneof(fc.constant(null), text()),
      reading: fc.boolean(),
      capped: fc.boolean(),
    }),
  ),
  find: int(0, 100).chain((count) => fc.record({ query: text(), count: fc.constant(count), current: int(-1, count - 1), capped: fc.boolean() })),
  warnings: fc.array(fc.record({ key: word, count: int(), names: names.map((n) => n.map((s) => s.slice(0, WARNINGS.maxName))) }, { requiredKeys: ["key", "count"] }), { maxLength: 6 }),
  archive: fc.record({
    members: fc.array(fc.record({ index: int(), name: text(), uncompressedSize: fc.oneof(fc.constant(-1), real(0, 1e12)), encrypted: fc.boolean() }), { maxLength: 4 }),
    opening: fc.oneof(fc.constant(null), int()),
    opened: fc.oneof(
      fc.constant(null),
      fc.record({
        member: fc.record({ index: int(), name: text(), uncompressedSize: real(0, 1e9), encrypted: fc.boolean() }),
        name: text(),
        format: fc.oneof(fc.constant(null), text(8)),
        session: int(1),
      }),
    ),
    refused: fc.oneof(fc.constant(null), fc.record({ key: fc.constantFrom(...ARCHIVE_REFUSALS) })),
  }),
  media: fc.record({
    kind: fc.constantFrom("video", "audio"),
    paused: fc.boolean(),
    ended: fc.boolean(),
    currentTime: real(0, 1e5),
    duration: fc.oneof(real(0, 1e5), fc.constant(Infinity)),
    buffered: real(0, 1e5),
    volume: real(0, 1),
    muted: fc.boolean(),
    rate: real(0.1, 16),
    waiting: fc.boolean(),
    blocked: fc.boolean(),
  }),
  attachments: fc.record({
    items: fc.array(fc.record({ id: int(), name: text(), size: real(0, 1e12) }, { requiredKeys: ["id", "name"] }), { maxLength: 4 }),
    capped: fc.boolean(),
    opening: fc.oneof(fc.constant(null), int()),
    failed: fc.oneof(fc.constant(null), fc.record({ id: int(), key: fc.constantFrom(...ATTACHMENT_FAILURES) })),
  }),
  sheets: fc.record(
    {
      items: fc.array(fc.record({ index: int(), name: text() }), { maxLength: 6 }),
      current: int(),
      selected: fc.record({ range: fc.constantFrom("A1", "B:D", "2:9"), text: text(), formula: text(), copies: fc.boolean() }, { requiredKeys: ["range", "text", "copies"] }),
    },
    { requiredKeys: ["items", "current"] },
  ),
  pictures: fc.record({ count: int(0, MAX_ITEMS), space: fc.constantFrom(...REGION_SPACES) }),
  viewport: fc.oneof(
    fc.constant(null),
    fc.record({ space: fc.constantFrom("page", "pixels", "drawing"), page: int(1, MAX_ITEMS), region: rect }),
    fc.record({ space: fc.constant("camera"), page: int(1, MAX_ITEMS), region: camera, layout: text() }, { requiredKeys: ["space", "page", "region"] }),
  ),
  highlights: fc.record({
    items: fc.array(fc.record({ id: text(), state: fc.constantFrom("pending", "shown", "missing"), page: fc.oneof(fc.constant(null), int(1, MAX_ITEMS)), rects: fc.array(box, { maxLength: 4 }) }), { maxLength: 4 }),
    current: fc.oneof(fc.constant(null), text()),
  }),
};

const snapshot = fc.constantFrom(...CONTROLLER_KEYS).chain((key) => snapshots[key].map((value) => ({ key, value })));
const controllerValues = fc.record(Object.fromEntries(CONTROLLER_KEYS.map((k) => [k, snapshots[k]])), { requiredKeys: [] });
const statics = fc.record({ pages: fc.record({ goTo: fc.boolean(), label: fc.boolean(), step: fc.boolean() }), ground: fc.record({ light: color, dark: color }), comments: fc.record({ known: fc.boolean() }) }, { requiredKeys: [] });
const policyList = fc.array(fc.constantFrom("'self'", "https://a.test", "blob:", "data:"), { maxLength: 4 });
const formats = fc.subarray([...BUILTIN_ORDER]);

const picture = fc.record({ w: int(1, 64), h: int(1, 64) }).map(({ w, h }) => new FakeBitmap(w, h));
const rasterOk = picture.chain((bitmap) =>
  fc.oneof(
    fc.record({ ok: fc.constant(true), bitmap: fc.constant(bitmap), width: fc.constant(bitmap.width), height: fc.constant(bitmap.height), page: int(1, MAX_ITEMS), space: fc.constant("frame") }),
    fc.record(
      { ok: fc.constant(true), bitmap: fc.constant(bitmap), width: fc.constant(bitmap.width), height: fc.constant(bitmap.height), page: int(1, MAX_ITEMS), layout: text(), space: fc.constant("drawing"), region: rect },
      { requiredKeys: ["ok", "bitmap", "width", "height", "page", "space", "region"] },
    ),
    fc.record({ ok: fc.constant(true), bitmap: fc.constant(bitmap), width: fc.constant(bitmap.width), height: fc.constant(bitmap.height), page: int(1, MAX_ITEMS), space: fc.constant("camera"), region: camera }),
  ),
);

/** The session a host has (0), mostly, so that a message reaches its stores. */
const sessionNumber = fc.oneof({ weight: 4, arbitrary: fc.constant(0) }, { weight: 1, arbitrary: int() });

type Valid = { [T in FrameMessage["type"]]: fc.Arbitrary<Record<string, unknown>> };
const VALID: Valid = {
  ready: fc.record({ type: fc.constant("ready"), protocol: fc.constant(PROTOCOL), policy: fc.oneof(fc.constant(null), fc.record({ script: policyList, connect: policyList, img: policyList, media: policyList })), formats: fc.oneof(fc.constant(null), formats) }),
  status: fc.record({
    type: fc.constant("status"),
    session: sessionNumber,
    status: fc.oneof(
      fc.record({ phase: fc.constantFrom("loading", "converting"), progress: fraction, step: fc.constantFrom(...LOAD_STEPS) }, { requiredKeys: ["phase"] }),
      fc.record({ phase: fc.constant("ready"), partial: fc.constant(true) }, { requiredKeys: ["phase"] }),
      fc.record({ phase: fc.constant("empty") }),
      fc.record({ phase: fc.constant("error"), code: fc.constantFrom(...ERROR_CODES) }),
    ),
  }),
  findkey: fc.record({ type: fc.constant("findkey") }),
  controllers: fc.record({ type: fc.constant("controllers"), session: sessionNumber, values: controllerValues, statics }),
  state: snapshot.chain(({ key, value }) => fc.record({ type: fc.constant("state"), session: sessionNumber, key: fc.constant(key), value: fc.constant(value) })),
  done: fc.record({ type: fc.constant("done"), call: int(), ok: fc.boolean() }),
  link: fc.record({ type: fc.constant("link"), url: fc.webUrl() }),
  save: fc.record({ type: fc.constant("save"), name: fc.string(), data: fc.uint8Array({ maxLength: 8 }).map((b) => b.slice().buffer) }),
  read: fc.record({ type: fc.constant("read"), id: int(), generation: int(0, 5), offset: int(), length: int() }),
  fetch: fc.record({ type: fc.constant("fetch"), id: int(), path: text() }),
  cancel: fc.record({ type: fc.constant("cancel"), id: int() }),
  key: fc.record({ type: fc.constant("key"), key: fc.constantFrom(...NAV_KEYS), shift: fc.boolean(), repeat: fc.boolean() }),
  rastered: fc.oneof(
    fc.record({ type: fc.constant("rastered"), id: int(), result: rasterOk }),
    fc.record({ type: fc.constant("rastered"), id: int(), result: fc.record({ ok: fc.constant(false), code: fc.constantFrom(...RASTER_ERROR_CODES) }) }),
  ),
  replaced: fc.record({ type: fc.constant("replaced"), call: int(), ok: fc.boolean(), kept: fc.constant(true) }, { requiredKeys: ["type", "call", "ok"] }),
  sniffed: fc.record({ type: fc.constant("sniffed"), call: int(), format: fc.oneof(fc.constant(null), fc.constantFrom(...BUILTIN_ORDER)) }),
  pong: fc.record({ type: fc.constant("pong") }),
  prefetched: fc.record({ type: fc.constant("prefetched"), ok: fc.boolean() }),
};
const TYPES = Object.keys(VALID) as FrameMessage["type"][];
const valid = fc.oneof(...TYPES.map((t) => VALID[t]));

// ── Mutation: change a valid message where it is deep ────────────────────────

type Step = (string | number)[];
const isPlain = (v: unknown): v is Record<string, unknown> | unknown[] => typeof v === "object" && v !== null && (Array.isArray(v) || Object.getPrototypeOf(v) === Object.prototype);

/** Copies plain objects and arrays, keeps every other value (a bitmap) as it is. */
function clone<T>(v: T, depth = 0): T {
  if (depth > 40) return v;
  if (Array.isArray(v)) return v.map((x) => clone(x, depth + 1)) as T;
  if (isPlain(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, clone(x, depth + 1)])) as T;
  return v;
}

/** The places of a message, as paths to its containers and its leaves. */
function places(v: unknown, at: Step = [], out: Step[] = []): Step[] {
  out.push(at);
  if (at.length > 7 || !isPlain(v)) return out;
  const keys = Array.isArray(v) ? v.slice(0, 4).map((_, i) => i) : Object.keys(v).slice(0, 12);
  for (const k of keys) places((v as Record<string | number, unknown>)[k], [...at, k], out);
  return out;
}

function at(root: unknown, path: Step): unknown {
  return path.reduce<unknown>((v, k) => (v as Record<string | number, unknown>)[k], root);
}

const put = (o: object, key: string | number, value: unknown) => Object.defineProperty(o, key, { value, enumerable: true, writable: true, configurable: true });

/** Names a message has (or could be taken to have) in it, to add where they do not belong. */
const FIELD_NAMES = [
  ...["type", "session", "status", "phase", "values", "statics", "key", "value", "call", "ok", "url", "id", "generation", "offset", "length", "path", "result", "bitmap", "code", "protocol", "policy", "formats"],
  ...["region", "projection", "position", "target", "up", "aspect", "space", "page", "layout", "items", "names", "details", "partial", "step", "progress", "width", "height", "x", "y", "min", "max", "scale"],
  ...HOSTILE_KEYS,
];

type Mutation = { kind: "set" | "delete" | "add" | "copy" | "hole" | "inflate" | "retype"; place: number; value: unknown; key: number };

function mutate<T>(message: T, mutations: Mutation[]): unknown {
  let root: unknown = clone(message);
  for (const m of mutations) {
    const all = places(root);
    const path = all[m.place % all.length]!;
    const target = at(root, path);
    if (path.length === 0 && m.kind === "set") {
      root = m.value;
      continue;
    }
    const parent = path.length ? (at(root, path.slice(0, -1)) as Record<string | number, unknown>) : null;
    const last = path[path.length - 1]!;
    switch (m.kind) {
      case "set":
        if (parent) put(parent, last, m.value);
        break;
      case "delete":
        if (Array.isArray(parent)) parent.splice(Number(last), 1);
        else if (parent) delete parent[last];
        break;
      case "add": {
        // Into one of the message's objects, the drawn place picking among them.
        const objects = all.filter((p) => {
          const o = at(root, p);
          return isPlain(o) && !Array.isArray(o);
        });
        if (objects.length) put(at(root, objects[m.place % objects.length]!) as object, FIELD_NAMES[m.key % FIELD_NAMES.length]!, m.value);
        break;
      }
      case "copy":
        // Another part of the message where this one is: the right value in the wrong place.
        if (parent) put(parent, last, clone(at(root, all[m.key % all.length]!)));
        break;
      case "hole": {
        // A sparse array: `every`, `map` and `filter` skip its holes.
        const lists = all.filter((p) => Array.isArray(at(root, p)) && (at(root, p) as unknown[]).length);
        if (lists.length) {
          const list = at(root, lists[m.place % lists.length]!) as unknown[];
          delete list[m.key % list.length];
        }
        break;
      }
      case "inflate":
        // A list with the first entry again and again, past or near the limits.
        if (Array.isArray(target) && target.length) {
          const sizes = [WARNINGS.maxEntries + 1, WARNINGS.maxNames + 1, MAX_HIGHLIGHTS + 1, MAX_HIGHLIGHT_RECTS + 1, MAX_ITEMS + 1];
          const n = sizes[m.key % sizes.length]!;
          const copy = Array.from({ length: n }, () => clone(target[0]));
          if (parent) put(parent, last, copy);
        }
        break;
      case "retype":
        if (isPlain(root) && !Array.isArray(root)) put(root, "type", TYPES[m.key % TYPES.length]);
        break;
    }
  }
  return root;
}

const mutation: fc.Arbitrary<Mutation> = fc.record({
  kind: fc.constantFrom("set", "set", "set", "delete", "add", "add", "copy", "hole", "inflate", "retype"),
  place: fc.nat(),
  value: hostile,
  key: fc.nat(),
});
const mutated = fc.tuple(valid, fc.array(mutation, { minLength: 1, maxLength: 3 })).map(([m, ms]) => mutate(m, ms));

/** Random data of every kind a structured clone carries, with the names of the protocol as keys. */
const random = fc.anything({
  maxDepth: 4,
  key: fc.oneof(fc.constantFrom(...FIELD_NAMES), fc.string({ maxLength: 6 })),
  withBigInt: true,
  withDate: true,
  withMap: true,
  withSet: true,
  withTypedArray: true,
  withSparseArray: true,
  withNullPrototype: true,
  withObjectString: true,
});
/** A random message of a real type: its fields are random. */
const randomTyped = fc
  .tuple(fc.constantFrom(...TYPES), fc.dictionary(fc.constantFrom(...FIELD_NAMES), fc.oneof(hostile, random), { maxKeys: 8 }))
  .map(([type, fields]) => ({ ...fields, type }));
const anyMessage = fc.oneof({ weight: 3, arbitrary: mutated }, { weight: 2, arbitrary: randomTyped }, { weight: 1, arbitrary: random }, { weight: 1, arbitrary: valid });

// ── What an accepted message must be, whatever came in ───────────────────────

/** Keys whose strings are shown to the user as a document's names: no control or bidirectional mark may survive in them. */
const SHOWN = new Set(["name", "title", "category", "storey", "globalId", "class", "value", "unit", "materials", "names"]);
/** The numbers that may be infinite: an open zoom bound and a live stream's length. */
const OPEN = new Set(["max", "duration"]);
const ENDS = [Object.prototype, Array.prototype];

/** The objects and arrays inside `v`, by identity. */
function containers(v: unknown, seen = new Set<object>()): Set<object> {
  const stack = [v];
  while (stack.length && seen.size < 200_000) {
    const x = stack.pop();
    if (typeof x !== "object" || x === null || seen.has(x)) continue;
    seen.add(x);
    if (Array.isArray(x)) {
      if (x.length <= 1000) for (const e of x) stack.push(e);
    } else if (isPlain(x)) for (const e of Object.values(x)) stack.push(e);
  }
  return seen;
}

/** Throws, naming where, if `out` is not plain, bounded, finite, shown safely and apart from `input`. */
function assertSane(out: unknown, input?: unknown, key = "", path = "$", depth = 0, belongsTo?: Set<object>): void {
  const given = belongsTo ?? (input === undefined ? new Set<object>() : containers(input));
  const fail = (why: string): never => {
    throw new Error(`${path}: ${why}`);
  };
  if (depth > 64) fail("nested deeper than any message is");
  switch (typeof out) {
    case "undefined":
      return;
    case "boolean":
      return;
    case "number":
      if (!Number.isFinite(out) && !OPEN.has(key)) fail(`the number ${out}`);
      return;
    case "string":
      if (out.length > MAX_HIGHLIGHT_TEXT) fail(`a string of ${out.length}`);
      if (SHOWN.has(key) && shownName(out) !== out) fail(`the name ${JSON.stringify(out)} keeps what must not show`);
      return;
    case "object":
      break;
    default:
      fail(`a ${typeof out}`);
  }
  if (typeof out !== "object" || out === null) return;
  if (out instanceof FakeBitmap) {
    // Only a picture within the limits, and not closed.
    if (out.closed || !(out.width >= 1 && out.height >= 1 && out.width <= MAX_PICTURE_EDGE && out.height <= MAX_PICTURE_EDGE && out.width * out.height <= MAX_PICTURE_PIXELS)) fail("a bitmap past the limits");
    return;
  }
  // The bytes of a `save` are handed on as they came, like a picture.
  if (key === "data" && Object.prototype.toString.call(out) === "[object ArrayBuffer]") return;
  if (!ENDS.includes(Object.getPrototypeOf(out))) fail("an object that is not plain");
  if (given.has(out)) fail("the very object that was sent");
  if (Array.isArray(out)) {
    if (out.length > MAX_ITEMS) fail(`a list of ${out.length}`);
    for (let i = 0; i < out.length; i++) {
      if (!(i in out)) fail(`a hole at ${i}`);
      assertSane(out[i], undefined, key, `${path}[${i}]`, depth + 1, given);
    }
    return;
  }
  for (const k of Object.keys(out)) {
    if (k === "__proto__" || k === "constructor") fail(`the key ${k}`);
    assertSane((out as Record<string, unknown>)[k], undefined, k, `${path}.${k}`, depth + 1, given);
  }
}

/** The pictures in `v`, wherever they are. */
function bitmapsIn(v: unknown): FakeBitmap[] {
  return [...containers(v)].filter((x): x is FakeBitmap => x instanceof FakeBitmap);
}

/** Runs one message through the check: it must not throw, and what it accepts must be sane, closed over a second check, and the bitmaps it drops closed. */
function checkOnce(input: unknown): FrameMessage | null {
  const bitmaps = bitmapsIn(input);
  const out = checkFrameMessage(input);
  if (out === null) {
    for (const b of bitmaps) expect(b.closed, "a bitmap of a refused message").toBe(true);
    return null;
  }
  assertSane(out, input);
  const pages: { current: number; total: number } | null | undefined = out.type === "state" && out.key === "pages" ? (out.value as { current: number; total: number } | null) : out.type === "controllers" ? out.values.pages : undefined;
  if (pages) expect(pages.current, "a page past the last").toBeLessThanOrEqual(pages.total);
  // Only the picture of an accepted `rastered` is kept: any other, in any message, is closed.
  const kept = out.type === "rastered" && out.result.ok ? out.result.bitmap : null;
  for (const b of bitmaps) expect(b.closed || b === kept, "a bitmap neither kept nor closed").toBe(true);
  if (out.type === "rastered") return out;
  expect(checkFrameMessage(out), "a second check of what was accepted").toEqual(out);
  return out;
}

// ── The checks of the protocol ───────────────────────────────────────────────

describe("the frame's messages, checked", () => {
  it("accept every valid message of every type, and keep it as it is", () => {
    // The names hold no character that is hidden, so none is replaced.
    fc.assert(
      fc.property(valid, (message) => {
        const out = checkOnce(message);
        expect(out, JSON.stringify(message)).not.toBeNull();
        if (message.type !== "rastered") expect(JSON.parse(JSON.stringify(out))).toEqual(JSON.parse(JSON.stringify(message)));
      }),
      params(),
    );
  });

  it("never throw on a valid message with places changed, and accept only what is sane", () => {
    fc.assert(
      fc.property(mutated, (m) => void checkOnce(m)),
      params(RUNS * 4),
    );
  });

  it("never throw on random data, or random fields under a real type", () => {
    fc.assert(
      fc.property(fc.oneof(random, randomTyped), (m) => void checkOnce(m)),
      params(RUNS * 2),
    );
  });

  it("refuse a message whose type is none of the protocol's, whatever else it carries", () => {
    const known = new Set<string>(TYPES);
    const otherType = fc.oneof(fc.constantFrom(...HOSTILE_KEYS, "open", "bytes", "theme", "command", "", "READY"), fc.string({ maxLength: 12 }), random).filter((t) => typeof t !== "string" || !known.has(t));
    fc.assert(
      fc.property(otherType, fc.dictionary(fc.constantFrom(...FIELD_NAMES), random, { maxKeys: 5 }), (type, fields) => {
        expect(checkFrameMessage({ ...fields, type })).toBeNull();
      }),
      params(),
    );
  });

  it("clean every name of a snapshot: whatever its characters, none that is hidden shows", () => {
    const named = fc.oneof(
      fc.record({ key: fc.constant("outline"), value: fc.array(fc.record({ title: wild(), page: int(1), depth: int(0, 64), offset: fc.constant(null) }), { maxLength: 3 }) }),
      fc.record({ key: fc.constant("layers"), value: fc.record({ kind: fc.constant("layers"), items: fc.array(fc.record({ id: wild(), name: wild(), color, visible: fc.boolean() }), { maxLength: 3 }) }) }),
      fc.record({ key: fc.constant("selection"), value: fc.record({ name: wild(), category: wild(), storey: wild(), globalId: wild() }) }),
      fc.record({ key: fc.constant("sheets"), value: fc.record({ items: fc.array(fc.record({ index: int(), name: wild() }), { maxLength: 3 }), current: int() }) }),
      fc.record({ key: fc.constant("warnings"), value: fc.array(fc.record({ key: word, count: int(), names: fc.array(wild(), { maxLength: 3 }) }), { maxLength: 3 }) }),
    );
    fc.assert(
      fc.property(named, ({ key, value }) => {
        const out = checkSnapshot(key as "outline", value);
        expect(out).not.toBeUndefined();
        assertSane(out, value);
      }),
      params(),
    );
  });

  it("bound the lists, texts and numbers of every snapshot", () => {
    // Each key against values of every other key's kind, and against hostile ones.
    fc.assert(
      fc.property(fc.constantFrom(...CONTROLLER_KEYS), fc.oneof(hostile, random, fc.constantFrom(...CONTROLLER_KEYS).chain((k) => snapshots[k])), (key, value) => {
        const out = checkSnapshot(key, value);
        if (out !== undefined) assertSane(out, value);
      }),
      params(RUNS * 2),
    );
  });
});

describe("a picture from the frame", () => {
  it("is kept only within the limits and as the frame says it is, and every other is closed", () => {
    const claim = fc.oneof(int(-2, 20), real(-5, 5), fc.constantFrom(NaN, Infinity, MAX_PICTURE_EDGE, MAX_PICTURE_EDGE + 1, 2 ** 40));
    fc.assert(
      fc.property(
        fc.oneof(int(0, 20), fc.constantFrom(MAX_PICTURE_EDGE, MAX_PICTURE_EDGE + 1, MAX_PICTURE_EDGE * 2, 0)),
        fc.oneof(int(0, 20), fc.constantFrom(MAX_PICTURE_EDGE, MAX_PICTURE_EDGE + 1, 0)),
        claim,
        claim,
        fc.oneof(int(-1, 3), hostile),
        fc.constantFrom(...REGION_SPACES, "nowhere"),
        fc.oneof(rect, camera, hostile, fc.constant(undefined)),
        (w, h, width, height, page, space, region) => {
          const bitmap = new FakeBitmap(w, h);
          const out = checkOnce({ type: "rastered", id: 1, result: { ok: true, bitmap, width, height, page, space, ...(region !== undefined && { region }) } });
          if (out?.type === "rastered" && out.result.ok) {
            expect([out.result.width, out.result.height]).toEqual([w, h]);
            expect(w * h).toBeLessThanOrEqual(MAX_PICTURE_PIXELS);
            expect(bitmap.closed).toBe(false);
          } else expect(bitmap.closed).toBe(true);
        },
      ),
      params(),
    );
  });

  it("has a region of its own kind: fields of the other kind, or of both, change nothing and throw nothing", () => {
    const field = (valid: fc.Arbitrary<unknown>) => fc.oneof({ weight: 3, arbitrary: valid }, { weight: 1, arbitrary: hostile });
    const region = fc.record(
      {
        x: field(real(-10, 10)),
        y: field(real(-10, 10)),
        width: field(real(0.1, 10)),
        height: field(real(0.1, 10)),
        position: field(triple),
        target: field(triple),
        up: field(triple),
        aspect: field(real(0.1, 10)),
        projection: field(fc.oneof(fc.record({ type: fc.constant("perspective"), fov: real(1, 179) }), fc.record({ type: fc.constant("orthographic"), height: real(0.1, 10) }), fc.record({ type: hostile, fov: hostile, height: hostile, extra: hostile }))),
      },
      { requiredKeys: [] },
    );
    fc.assert(
      fc.property(region, fc.constantFrom(...REGION_SPACES), (r, space) => {
        const out = checkOnce({ type: "state", session: 0, key: "viewport", value: { space, page: 1, region: r } });
        if (out?.type === "state" && out.value) {
          // Only the fields of its kind are kept.
          const kept = (out.value as { region: Record<string, unknown> }).region;
          const own = space === "camera" ? ["position", "target", "up", "projection", "aspect"] : ["x", "y", "width", "height"];
          expect(Object.keys(kept).every((k) => own.includes(k)), JSON.stringify(kept)).toBe(true);
          if (space === "camera") expect(Object.keys(kept.projection as object).every((k) => ["type", "fov", "height"].includes(k))).toBe(true);
        }
        checkOnce({ type: "controllers", session: 0, values: { viewport: { space, page: 1, region: r } }, statics: {} });
        checkOnce({ type: "rastered", id: 1, result: { ok: true, bitmap: new FakeBitmap(2, 2), width: 2, height: 2, page: 1, space, region: r } });
      }),
      params(RUNS * 4),
    );
  });

  it("is closed when its id is not one, wherever the message is wrong", () => {
    for (const id of [NaN, -1, 1.5, "1", null, undefined, 2 ** 53]) {
      const bitmap = new FakeBitmap(4, 4);
      expect(checkFrameMessage({ type: "rastered", id, result: { ok: true, bitmap, width: 4, height: 4, page: 1, space: "frame" } })).toBeNull();
      expect(bitmap.closed).toBe(true);
    }
  });
});

describe("the links and paths a frame names", () => {
  const SCHEMES = ["http:", "https:", "mailto:"];
  const attack = [
    "javascript:alert(1)",
    " javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "java\tscript:alert(1)",
    "java\nscript:alert(1)",
    "\u0001javascript:alert(1)",
    "data:text/html,<script>1</script>",
    "blob:https://a.test/x",
    "file:///etc/passwd",
    "ws://a.test",
    "vbscript:x",
    "//evil.test",
    "/relative",
    "https://user@evil.test",
    "https://user:pw@evil.test",
    "https://bank.example@evil.test",
    "http://:pw@evil.test",
    "mailto:",
    "mailto:?subject=x",
    "",
    "http:",
  ];

  it("are followed only as an http, https or mailto address with a target, without credentials", () => {
    const urls = fc.oneof(
      fc.constantFrom(...attack),
      fc.webUrl(),
      fc.string({ maxLength: 80 }),
      fc.tuple(fc.constantFrom("javascript:", "data:", "http://", "https://", "mailto:", "HTTP://", " https://", "\thttps://", "file:", "//"), fc.string({ maxLength: 40 })).map(([a, b]) => a + b),
      fc.webUrl({ authoritySettings: { withUserInfo: true } }),
    );
    fc.assert(
      fc.property(urls, (url) => {
        const l = linkTarget(url);
        const f = followTarget(url);
        if (l !== null) {
          const p = new URL(l);
          expect(["http:", "https:"]).toContain(p.protocol);
          expect([p.username, p.password]).toEqual(["", ""]);
        }
        if (f !== null) {
          const p = new URL(f);
          expect(SCHEMES).toContain(p.protocol);
          expect([p.username, p.password]).toEqual(["", ""]);
          if (p.protocol === "mailto:") expect(p.pathname).not.toBe("");
        }
        // A web address is followed as it is linked; else only a mailto address with a target is.
        expect(f).toBe(l ?? followOf(url));
      }),
      params(RUNS * 2),
    );
  });

  it("are refused when the frame's message is not text within the limits", () => {
    fc.assert(
      fc.property(hostile, (url) => {
        const out = checkFrameMessage({ type: "link", url });
        if (out) expect(typeof (out as { url: unknown }).url === "string" && (out as { url: string }).url.length <= MAX_URL).toBe(true);
        const fetched = checkFrameMessage({ type: "fetch", id: 1, path: url });
        if (fetched) expect(typeof (fetched as { path: unknown }).path === "string" && (fetched as { path: string }).path.length <= MAX_PATH).toBe(true);
      }),
      params(),
    );
  });
});

/** `followTarget` for a mailto address, from the standard URL parser. */
function followOf(url: string): string | null {
  try {
    const p = new URL(url);
    return p.protocol === "mailto:" && p.pathname ? p.href : null;
  } catch {
    return null;
  }
}

describe("the colours a frame names", () => {
  it("are decided fast, whatever the spaces and digits", () => {
    const shapes = fc.oneof(
      fc.constantFrom(" ", ",", "/", "1", ".", "-", "e", "%", "d").chain((c) => fc.integer({ min: 1, max: 96 }).map((n) => `rgb(${c.repeat(n)}`)),
      fc.array(fc.constantFrom(" ", "1", ",", ".", "e-", "%", "/"), { maxLength: 100 }).map((a) => `color(srgb ${a.join("")}`),
      fc.array(fc.constantFrom(" ", "1", ".", "deg", "%"), { maxLength: 100 }).map((a) => `hsl(${a.join("")})x`),
    );
    const start = performance.now();
    fc.assert(fc.property(shapes, (s) => typeof isColor(s) === "boolean"), params());
    expect(performance.now() - start).toBeLessThan(2000);
  });
});

describe("the frame's checks of what the host sends", () => {
  it("never throw, whatever the host page's messages hold", () => {
    const checks = [checkBytes, checkCommand, checkThemeMessage, checkRaster, checkUnraster, checkPing, checkWatch, checkOptions, checkHighlights, checkStatus];
    const keyed = [(v: unknown) => checkOpen(v, BUILTIN_ORDER), (v: unknown) => checkReplace(v, BUILTIN_ORDER), (v: unknown) => checkSniff(v, BUILTIN_ORDER)];
    fc.assert(
      fc.property(fc.oneof(random, randomTyped, hostile), (v) => {
        for (const check of [...checks, ...keyed]) {
          const out = check(v);
          if (out && typeof out === "object") expect(() => assertSane(out, v)).not.toThrow();
        }
        expect(hostMessageType(v) === null || typeof (v as { type: unknown }).type === "string").toBe(true);
      }),
      params(RUNS * 2),
    );
  });
});

// ── The host's handler ───────────────────────────────────────────────────────

const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const FILE = 2000;

/** A file read by ranges and played frame: what `mount` of host.test.ts does, to the handler's own port. */
async function mount() {
  const reads: [number, number][] = [];
  const opened: string[] = [];
  const ranges: ByteRanges = {
    size: FILE,
    read: async (offset, length) => {
      reads.push([offset, length]);
      return new Uint8Array(length).fill(7);
    },
  };
  const viewer = createSandboxedViewer({ url: "https://frame.test/index.html", frameTimeoutMs: 0 });
  const host = document.createElement("div");
  document.body.append(host);
  const session: Session = viewer.mount(host, { id: "f", name: "doc.pdf", source: { ranges }, tree: {
      path: "doc.pdf",
      paths: ["doc.pdf", "a/b.dwg"],
      open: async (path) => {
        opened.push(path);
        return { bytes: new Uint8Array(5) };
      },
    },
  });
  const iframe = host.querySelector("iframe")!;
  const hello: { transfer: MessagePort[] }[] = [];
  iframe.contentWindow!.postMessage = ((_m: unknown, _t: string, transfer: MessagePort[]) => hello.push({ transfer })) as never;
  const Channel = globalThis.MessageChannel;
  const channels: MessageChannel[] = [];
  vi.stubGlobal(
    "MessageChannel",
    class extends Channel {
      constructor() {
        super();
        channels.push(this);
      }
    },
  );
  iframe.dispatchEvent(new Event("load"));
  const port = hello[0]!.transfer[0]!;
  const received: any[] = [];
  port.onmessage = (e: MessageEvent) => {
    received.push(e.data);
    if (e.data?.type === "sniff") port.postMessage({ type: "sniffed", call: e.data.call, format: "pdf" });
  };
  // Handed to the handler as it is, as the port would hand it.
  const inject = (data: unknown) => channels[0]!.port1.onmessage?.({ data } as MessageEvent);
  inject({ type: "ready", protocol: PROTOCOL, policy: null, formats: null });
  await vi.waitFor(() => expect(received.some((m) => m.type === "open")).toBe(true), { timeout: 2000, interval: 2 });
  return {
    session,
    inject,
    received,
    reads,
    opened,
    port,
    channels,
    end: () => {
      // The host's wall around the handler says what it caught: nothing may reach it.
      const caught = vi.mocked(console.warn).mock.calls.filter(([, cause]) => cause instanceof Error && cause.message === HANDLER_FAILED).map(([, cause]) => String((cause as Error).cause));
      session.destroy();
      host.remove();
      expect(caught, "a throw out of the host's handler").toEqual([]);
    },
  };
}

describe("the host's handler", () => {
  it("takes any message without throwing, shows the stores only what is sane, and answers with messages of the protocol", async () => {
    await fc.assert(
      // Controllers first, so that the later messages find the stores they would change.
      fc.asyncProperty(fc.tuple(VALID.controllers.map((m) => ({ ...m, session: 0 })), fc.array(anyMessage, { minLength: 1, maxLength: 5 })), async ([first, rest]) => {
        const h = await mount();
        const messages = [first, ...rest];
        try {
          const bitmaps = messages.flatMap(bitmapsIn);
          for (const m of messages) h.inject(m);
          await tick();
          for (const sent of h.received) expect(hostMessageType(sent), JSON.stringify(sent)).not.toBeNull();
          // Whatever the frame did, the stores hold only checked data.
          const controllers = h.session.controllers.get() as Record<string, { get?: () => unknown }>;
          for (const [key, c] of Object.entries(controllers)) {
            if (typeof c?.get !== "function") continue;
            // The archive's opened member is a live session of the host's own, with functions.
            const value = key === "archive" ? { ...(c.get() as { opened: object | null }), opened: null } : c.get();
            assertSane(value, undefined, key, key);
          }
          const status = h.session.status.get();
          expect(["loading", "converting", "ready", "empty", "error"]).toContain(status.phase);
          // No picture was asked for, so none is kept.
          for (const b of bitmaps) expect(b.closed, "a picture nobody asked for, kept").toBe(true);
        } finally {
          h.end();
        }
      }),
      params(HOST_RUNS),
    );
  }, HOST_TIMEOUT);

  it("answers a read only within the file and the limits, and a fetch only for a path it listed", async () => {
    const ints = fc.oneof(int(0, FILE * 2), fc.constantFrom(-1, NaN, Infinity, 2 ** 53, 2 ** 31, READS.maxLength, READS.maxLength + 1, FILE, FILE - 1), hostile);
    const asks = fc.array(
      fc.oneof(
        fc.record({ type: fc.constant("read"), id: fc.oneof(int(0, 12), hostile), generation: fc.oneof(fc.constantFrom(0, 1), ints), offset: ints, length: ints }),
        fc.record({ type: fc.constant("fetch"), id: fc.oneof(int(0, 12), hostile), path: fc.oneof(fc.constantFrom("a/b.dwg", "doc.pdf", "a/../b.dwg", "/a/b.dwg", "A/b.dwg", "../a/b.dwg", "a/b.dwg\0", "", "__proto__", "constructor"), hostile) }),
        fc.record({ type: fc.constant("cancel"), id: fc.oneof(int(0, 12), hostile) }),
      ),
      { minLength: 1, maxLength: 20 },
    );
    await fc.assert(
      fc.asyncProperty(asks, async (messages) => {
        const h = await mount();
        try {
          // The head the host reads for the frame at the start is its own.
          const before = h.reads.length;
          for (const m of messages) h.inject(m);
          await tick(5);
          const asked = h.reads.slice(before);          for (const [offset, length] of asked) {
            expect(Number.isSafeInteger(offset) && Number.isSafeInteger(length), "integers").toBe(true);
            expect(offset >= 0 && length >= 1 && length <= READS.maxLength && offset + length <= FILE, `a read of ${length} at ${offset}`).toBe(true);
          }
          expect(asked.length, "reads started").toBeLessThanOrEqual(messages.length);
          expect(h.opened.every((p) => ["doc.pdf", "a/b.dwg"].includes(p)), `a file opened: ${h.opened}`).toBe(true);
          for (const answer of h.received.filter((m) => m.type === "bytes")) {
            if ("data" in answer) expect(answer.data.byteLength).toBeLessThanOrEqual(FILE);
            else expect(["refused", "failed"]).toContain(answer.error);
          }
        } finally {
          h.end();
        }
      }),
      params(HOST_RUNS),
    );
  }, HOST_TIMEOUT);

  it("is not moved by ports or buffers sent along, or sent as the message", async () => {
    const h = await mount();
    try {
      const sides = new MessageChannel();
      const buffer = new ArrayBuffer(16);
      // Over the real port, as a frame's page would.
      h.port.postMessage({ type: "pong", extra: sides.port1 }, [sides.port1]);
      h.port.postMessage(sides.port2, [sides.port2]);
      h.port.postMessage(buffer, [buffer]);
      const more = new MessageChannel();
      h.port.postMessage({ type: "link", url: "https://a.test/", port: more.port1 }, [more.port1]);
      const again = new MessageChannel();
      h.port.postMessage({ type: "controllers", session: 0, values: { zoom: again.port1 }, statics: {} }, [again.port1]);
      await tick(20);
      // Still handling messages: a read is answered.
      h.port.postMessage({ type: "read", id: 1, generation: 0, offset: 0, length: 4 });
      await vi.waitFor(() => expect(h.received.some((m) => m.type === "bytes" && m.id === 1)).toBe(true), { timeout: 2000, interval: 2 });
      expect(h.session.status.get().phase).not.toBe("error");
      expect(h.session.controllers.get().zoom).toBeUndefined();
    } finally {
      h.end();
    }
  });
});
