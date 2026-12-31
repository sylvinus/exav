import { describe, expect, it, vi } from "vitest";

import { BUILTIN_ORDER } from "../core/formats.js";
import { MAX_HIGHLIGHT_TEXT, MAX_HIGHLIGHTS } from "../core/highlights.js";
import { MAX_PICTURE_EDGE, MAX_PICTURE_PIXELS } from "../core/pictures.js";
import type { OfficeViewOptions } from "../office/exav/options.js";
import {
  BYTES_PER_WORK,
  capsOf,
  checkBytes,
  checkSnapshot,
  WORK_PER_MESSAGE,
  checkCommand,
  checkFieldLimits,
  checkFrameLimits,
  checkFrameMessage,
  checkHighlights,
  checkOpen,
  checkOptions,
  checkPing,
  checkRaster,
  checkReplace,
  checkSniff,
  checkThemeMessage,
  checkUnraster,
  checkWatch,
  type ControllerKey,
  DEFAULT_FRAME_LIMITS,
  fieldLimits,
  type FieldLimits,
  fitSnapshot,
  fitWarnings,
  followTarget,
  type FrameLimits,
  isColor,
  isRefusedOpen,
  linkTarget,
  MAX_ITEMS,
  MAX_TEXT,
  PROTOCOL,
  MAX_PATH,
  READS,
  TREE,
  refusedRasterId,
  refusedReplaceCall,
  scan,
  type Snapshots,
  useCaps,
  WARNINGS,
} from "./protocol.js";

describe("an IFC selection from the frame", () => {
  const state = (value: unknown) => checkFrameMessage({ type: "state", session: 0, key: "selection", value });
  const wall = { name: "Wall", category: "IFCWALL" };
  const item = { name: "FireRating", value: "2HR", unit: "" };
  const set = { name: "Pset_WallCommon", quantities: false, fromType: false, items: [item] };
  const details = { type: { class: "IFCWALLTYPE", name: "Basic" }, materials: ["Concrete"], sets: [set], truncated: false };
  const value = (v: unknown) => (state(v)?.type === "state" ? (state(v) as { value: unknown }).value : null);

  it("keeps the GlobalId and what the file says of the element, as it came", () => {
    expect(state({ ...wall, globalId: "2O2Fr$t4X7Zf8NOew3FLOH", details })).toEqual({ type: "state", session: 0, key: "selection", value: { ...wall, globalId: "2O2Fr$t4X7Zf8NOew3FLOH", details } });
    for (const d of ["waiting", "unavailable", { ...details, type: null, materials: [], sets: [] }]) expect(value({ ...wall, details: d })).toEqual({ ...wall, details: d });
  });

  it("shows every text of it as a document's names are, the bidirectional controls replaced", () => {
    const evil = "a\u{202e}b\u{2066}c\u{1}d";
    const shown = "a\u{fffd}b\u{fffd}c\u{fffd}d";
    const got = value({
      ...wall,
      globalId: evil,
      details: { type: { class: evil, name: evil }, materials: [evil], sets: [{ name: evil, quantities: true, fromType: true, items: [{ name: evil, value: evil, unit: evil }] }], truncated: true },
    });
    expect(got).toEqual({
      ...wall,
      globalId: shown,
      details: { type: { class: shown, name: shown }, materials: [shown], sets: [{ name: shown, quantities: true, fromType: true, items: [{ name: shown, value: shown, unit: shown }] }], truncated: true },
    });
  });

  it("is dropped, whole, for details of another shape, a text past the limit, or more entries than a list may have", () => {
    const bad: unknown[] = [
      "soon",
      { ...details, truncated: "no" },
      { ...details, type: "wall" },
      { ...details, materials: [7] },
      { ...details, sets: [{ ...set, quantities: 1 }] },
      { ...details, sets: [{ ...set, items: [{ ...item, value: 3 }] }] },
      { ...details, sets: [{ ...set, items: [{ ...item, value: "x".repeat(MAX_TEXT + 1) }] }] },
      { ...details, sets: [set, { ...set, items: Array.from({ length: MAX_ITEMS }, () => item) }] },
    ];
    for (const b of bad) expect(state({ ...wall, details: b }), JSON.stringify(b).slice(0, 80)).toBeNull();
    expect(state({ ...wall, globalId: "x".repeat(MAX_TEXT + 1) })).toBeNull();
  });

  it("is fitted by the frame to what the host takes: texts cut, entries left out and the lists said to be cut", () => {
    const long = "v".repeat(MAX_TEXT + 100);
    const many = { ...details, sets: [{ ...set, items: Array.from({ length: MAX_ITEMS + 5 }, () => ({ ...item, value: long })) }] };
    const selection = { ...wall, globalId: long, details: many };
    expect(state(selection)).toBeNull();
    const fitted = fitSnapshot("selection", selection as never) as unknown as { details: { sets: { items: { value: string }[] }[]; truncated: boolean }; globalId: string };
    expect(fitted.globalId).toHaveLength(MAX_TEXT);
    expect(fitted.details.sets[0]!.items).toHaveLength(MAX_ITEMS);
    expect(fitted.details.sets[0]!.items[0]!.value).toHaveLength(MAX_TEXT);
    expect(fitted.details.truncated).toBe(true);
    expect(state(fitted)).not.toBeNull();
    // A selection that is only waiting is left as it is.
    expect(fitSnapshot("selection", { ...wall, details: "waiting" } as never)).toEqual({ ...wall, details: "waiting" });
  });

  it("takes the plugin's limit on a tapped element's names and values to the frame as a number", () => {
    expect(checkOptions({ ifc: { maxPropertyBytes: 4096 } })).toEqual({ ifc: { maxPropertyBytes: 4096 } });
    expect(checkOptions({ ifc: { maxPropertyBytes: "4096" } })).toEqual({ ifc: {} });
    expect(checkOptions({ ifc: { maxPropertyBytes: 0 } })).toEqual({ ifc: { maxPropertyBytes: 0 } });
  });

  it("takes one address of fonts to the frame or a short list, without what is not an address", () => {
    const url = (value: unknown) => [checkOptions({ pdf: { fonts: { url: value } } }).pdf!.fonts!.url, checkOptions({ office: { fonts: { url: value } } }).office!.fonts!.url];
    const twice = (value: unknown) => [value, value];
    expect(url("/fonts/")).toEqual(twice("/fonts/"));
    expect(url(["/fonts/", "/fonts-cjk/"])).toEqual(twice(["/fonts/", "/fonts-cjk/"]));
    expect(url(["/fonts/", 1, null, { href: "/x/" }, ["/y/"]])).toEqual(twice(["/fonts/"]));
    expect(url(Array(16).fill("/f/"))).toEqual(twice(Array(16).fill("/f/")));
    expect(url(Array(17).fill("/f/"))).toEqual(twice(undefined));
    expect(url({ 0: "/fonts/", length: 1 })).toEqual(twice(undefined));
  });

  it("takes the PDF engine to the frame, by its two names alone", () => {
    // Typed so that an option added to `docx()` and the others has to be named here.
    const office: Required<OfficeViewOptions> = {
      fonts: { url: "/fonts/", timeoutMs: 5 },
      minZoom: 0.5,
      maxZoom: 3,
      drag: "select",
      prerenderMargin: "50%",
      pageMaxPixels: 1,
      detailMaxPixels: 2,
      outlineMaxDepth: 3,
      outlineMaxEntries: 4,
      maxFindHits: 5,
      maxExtractedBytes: 6,
      maxArchiveEntries: 7,
      maxPartBytes: 8,
      maxPages: 9,
      maxSheetCells: 0,
      comments: false,
      maxComments: 12,
      maxCommentBytes: 13,
      timeoutMs: 11,
    };
    expect(checkOptions({ office })).toEqual({ office });
    expect(checkOptions({ office: { ...Object.fromEntries(Object.keys(office).map((k) => [k, "x"])), converter: 1 } })).toEqual({ office: {} });
    expect([checkOptions({ pdf: { drag: "select" } })!.pdf!.drag, checkOptions({ pdf: { drag: "throw" } })!.pdf!.drag]).toEqual(["select", undefined]);
  });
});

describe("a status from the frame", () => {
  const status = (s: unknown) => checkFrameMessage({ type: "status", session: 0, status: s });
  it("keeps a load's step and progress", () => {
    expect(status({ phase: "converting", step: "convert", progress: 0.25 })).toEqual({
      type: "status",
      session: 0,
      status: { phase: "converting", step: "convert", progress: 0.25 },
    });
  });
  it("is refused with a step that is none of the viewer's, or a progress out of range", () => {
    expect(status({ phase: "loading", step: "mining" })).toBeNull();
    expect(status({ phase: "loading", step: "file", progress: 2 })).toBeNull();
  });
  it("says a password is asked for, never with what gives it", () => {
    expect(status({ phase: "password", wrong: true, reply: "x" })).toEqual({ type: "status", session: 0, status: { phase: "password", wrong: true } });
    expect(status({ phase: "password", wrong: "yes" })).toBeNull();
  });
  it("keeps a page's label and whether a find is still reading", () => {
    const state = (key: string, value: unknown) => checkFrameMessage({ type: "state", session: 0, key, value });
    expect(state("pages", { unit: "page", current: 1, total: 2, label: "iv" })).toMatchObject({ value: { label: "iv" } });
    expect(state("pages", { unit: "page", current: 1, total: 2, label: 4 })).toBeNull();
    expect(state("find", { query: "a", count: 0, current: -1, capped: false, searching: true })).toMatchObject({ value: { searching: true } });
  });
});

describe("the comments from a frame", () => {
  const state = (value: unknown) => checkFrameMessage({ type: "state", session: 0, key: "comments", value });
  const comment = { id: "1.0", page: 1, type: "Text", author: "A", date: "", text: "a\nb", area: { x: 0, y: 0, width: 0.5, height: 0.5 }, replies: [{ author: "B", date: "", text: "r" }] };
  const comments = (items: unknown[]) => ({ items, open: null, reading: false, capped: false });

  it("are refused unless each field is what it says, and within the limits", () => {
    expect(state(comments([comment]))).toMatchObject({ value: { items: [comment] } });
    expect(state(comments([{ ...comment, resolved: true }]))).toMatchObject({ value: { items: [{ resolved: true }] } });
    const bad = [
      { ...comment, resolved: "yes" },
      { ...comment, page: 0 },
      { ...comment, text: "x".repeat(MAX_TEXT + 1) },
      { ...comment, area: { x: -1, y: 0, width: 1, height: 1 } },
      { ...comment, replies: [{ author: "B", date: "", text: 3 }] },
      { ...comment, type: "a b" },
    ];
    for (const n of bad) expect(state(comments([n])), JSON.stringify(n).slice(0, 200)).toBeNull();
    expect(state(comments(Array.from({ length: MAX_ITEMS + 1 }, () => comment)))).toBeNull();
    // The replies of all the comments count together.
    const half = { ...comment, replies: Array.from({ length: MAX_ITEMS / 2 + 1 }, () => comment.replies[0]) };
    expect(state(comments([half]))).not.toBeNull();
    expect(state(comments([half, half]))).toBeNull();
  });

  it("carry no character that hides another, and no field of their own", () => {
    const out = state(comments([{ ...comment, author: "A\u202E", text: "t\u202E", href: "x" }])) as unknown as { value: { items: Record<string, unknown>[] } };
    expect(out.value.items[0]).toMatchObject({ author: "A\uFFFD", text: "t\uFFFD" });
    expect(out.value.items[0]).not.toHaveProperty("href");
  });

  it("are cut by the frame to what the host takes, and say so", () => {
    const long = "x".repeat(MAX_TEXT + 100);
    const fitted = fitSnapshot("comments", { items: [{ ...comment, text: long, type: "Text" }], open: null, reading: false, capped: false } as never);
    expect(state(fitted)).not.toBeNull();
    const many = fitSnapshot("comments", { items: Array.from({ length: MAX_ITEMS + 5 }, () => comment), open: null, reading: false, capped: false } as never) as unknown as { capped: boolean };
    expect(many.capped).toBe(true);
    expect(state(many)).not.toBeNull();
  });
});

describe("colours the host puts in a style", () => {
  it("are hex, or rgb()/hsl() of numbers, as the engines write them", () => {
    for (const c of ["#fff", "#212830", "#21283080", "rgb(255 0 0)", "rgb(1, 2, 3)", "hsl(120 42% 58%)", "rgba(1 2 3 / 0.5)"]) expect(isColor(c), c).toBe(true);
  });
  it("are nothing that could fetch, escape the declaration or be a keyword trick", () => {
    for (const c of ["url(https://x.test/)", "red", "#fff; background: url(x)", "rgb(1 2 3) url(x)", "var(--x)", "expression(alert(1))", "image-set(x)", `#${"0".repeat(100)}`, "", 1]) {
      expect(isColor(c), String(c)).toBe(false);
    }
  });
});

describe("frame messages", () => {
  it("are copied field by field: nothing beyond the protocol's fields reaches the host", () => {
    const m = checkFrameMessage({
      type: "controllers",
      session: 0,
      values: { selection: { name: "Wall", category: "IFCWALL", extra: "x" }, info: { triangles: 30 } },
      statics: { pages: { goTo: true, label: true, step: false, more: 1 } },
      sneaky: true,
    });
    expect(m).toEqual({ type: "controllers", session: 0, values: { selection: { name: "Wall", category: "IFCWALL" }, info: { triangles: 30 } }, statics: { pages: { goTo: true, label: true, step: false } } });
    // A selection's storey is text too.
    const s = (storey: unknown) => checkFrameMessage({ type: "controllers", session: 0, values: { selection: { name: "Wall", category: "IFCWALL", storey } }, statics: {} });
    expect(s("Level 1")).toMatchObject({ values: { selection: { name: "Wall", category: "IFCWALL", storey: "Level 1" } } });
    expect(s({ toString: 1 })).toMatchObject({ values: { selection: { name: "Wall", category: "IFCWALL" } } });
  });

  it("are refused when a list is longer, or a string, than the limits", () => {
    const items = (n: number, name = "a") => Array.from({ length: n }, (_, i) => ({ id: String(i), name, color: "#000", visible: true }));
    // A PDF's layers have no colour, and levels, locks and headings; its pictures the pages' paper.
    const state = (key: string, value: unknown) => checkFrameMessage({ type: "state", session: 0, key, value });
    const item = { id: "1.0", name: "Walls", color: "", visible: true, level: 2, locked: true, heading: true };
    expect(state("layers", { kind: "layers", items: [item] })).toMatchObject({ value: { items: [item] } });
    expect(state("layers", { kind: "layers", items: [{ ...item, level: "2" }] })).toBeNull();
    const pictures = { count: 1, space: "page", paper: [[612, 792]] };
    expect(state("pictures", pictures)).toMatchObject({ value: pictures });
    expect(state("pictures", { ...pictures, paper: [["1pt}body{", 792]] })).toBeNull();
    expect(state("pictures", { ...pictures, paper: [] })).toBeNull();
    const layers = (list: unknown[]) => ({ type: "state", session: 0, key: "layers", value: { kind: "layers", items: list } });
    expect(checkFrameMessage(layers(items(3)))).not.toBeNull();
    expect(checkFrameMessage(layers(items(MAX_ITEMS + 1)))).toBeNull();
    expect(checkFrameMessage(layers(items(1, "x".repeat(MAX_TEXT))))).not.toBeNull();
    expect(checkFrameMessage(layers(items(1, "x".repeat(MAX_TEXT + 1))))).toBeNull();
  });

  it("carry the storeys of a model, each with its elevation or none, and refuse a malformed one", () => {
    const state = (items: unknown[]) => ({ type: "state", session: 0, key: "storeys", value: { items } });
    const item = { id: "3", name: "Level 1", elevation: 3, visible: true };
    expect(checkFrameMessage(state([item, { ...item, id: "4", elevation: null }]))).toEqual(state([item, { ...item, id: "4", elevation: null }]));
    for (const bad of [{ ...item, elevation: "3" }, { ...item, elevation: Infinity }, { ...item, elevation: undefined }, { ...item, visible: 1 }, { ...item, name: 7 }]) {
      expect(checkFrameMessage(state([bad])), JSON.stringify(bad)).toBeNull();
    }
    expect(checkFrameMessage(state(Array.from({ length: MAX_ITEMS + 1 }, (_, i) => ({ ...item, id: String(i) }))))).toBeNull();
    // A command to them.
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "storeys", action: "setVisible", args: ["3", false] })).not.toBeNull();
  });

  it("are refused when a number is not one", () => {
    for (const value of [
      { unit: "page", current: 1.5, total: 2 },
      { unit: "page", current: -1, total: 2 },
      { unit: "page", current: "1", total: 2 },
      { unit: "pages", current: 1, total: 2 },
    ]) {
      expect(checkFrameMessage({ type: "state", session: 0, key: "pages", value }), JSON.stringify(value)).toBeNull();
    }
    expect(checkFrameMessage({ type: "state", session: 0, key: "pages", value: null })).toEqual({ type: "state", session: 0, key: "pages", value: null });
    expect(checkFrameMessage({ type: "state", session: 0.5, key: "pages", value: null })).toBeNull();
  });

  it("carry warnings and info under keys of plain words only", () => {
    expect(checkFrameMessage({ type: "state", session: 0, key: "warnings", value: [{ key: "scene_truncated", count: 1 }] })).not.toBeNull();
    expect(checkFrameMessage({ type: "state", session: 0, key: "warnings", value: [{ key: "__proto__", count: 1 }] })).toBeNull();
    expect(checkFrameMessage({ type: "state", session: 0, key: "warnings", value: [{ key: "a.b", count: 1 }] })).toBeNull();
    expect(checkFrameMessage({ type: "state", session: 0, key: "info", value: { constructor: 1 } })).toBeNull();
  });

  it("carry a model's figures under keys of camel case, and none an object already has", () => {
    const info = (value: unknown) => ({ type: "state", session: 0, key: "info", value });
    const figures = { triangles: 12, sizeX: 2, nonManifoldEdges: 0 };
    expect(checkFrameMessage(info(figures))).toEqual(info(figures));
    for (const bad of [{ toString: 1 }, { __proto__x: 1 }, { "a.b": 1 }, { size_x: 1 }, { sizeX: "2" }, { sizeX: Infinity }]) expect(checkFrameMessage(info(bad)), JSON.stringify(bad)).toBeNull();
  });

  it("carry the state of a drawing's text search, and a command to it", () => {
    const state = (value: unknown) => ({ type: "state", session: 0, key: "find", value });
    const found = { query: "door", count: 3, current: 1, capped: false };
    expect(checkFrameMessage(state(found))).toEqual(state(found));
    expect(checkFrameMessage(state({ query: "", count: 0, current: -1, capped: false }))).not.toBeNull();
    for (const bad of [{ ...found, current: 3 }, { ...found, count: 0, current: 0 }, { ...found, current: -2 }, { ...found, count: -1 }, { ...found, query: 1 }, { ...found, query: "x".repeat(257) }, { ...found, capped: "no" }]) {
      expect(checkFrameMessage(state(bad)), JSON.stringify(bad)).toBeNull();
    }
    for (const action of ["setQuery", "next", "prev"]) expect(checkCommand({ type: "command", call: 1, session: 0, target: "find", action, args: [] })).not.toBeNull();
  });

  it("carry the names a warning lists, as text, at most 16", () => {
    const warning = (names: unknown) => ({ type: "state", session: 0, key: "warnings", value: [{ key: "external_references", count: 1, names }] });
    expect(checkFrameMessage(warning(["walls.dwg"]))).toMatchObject({ value: [{ names: ["walls.dwg"] }] });
    expect(checkFrameMessage(warning([1]))).toBeNull();
    expect(checkFrameMessage(warning("walls.dwg"))).toBeNull();
    expect(checkFrameMessage(warning(Array(17).fill("x")))).toBeNull();
    expect(checkFrameMessage(warning(["x".repeat(257)]))).toBeNull();
  });

  it("list a member of undeclared size, and refuse any other negative size", () => {
    // @exav/unpack-wasm gives -1 for a size a gzip or xz stream does not declare.
    const archive = (uncompressedSize: number) => ({
      type: "state",
      session: 0,
      key: "archive",
      value: { members: [{ index: 0, name: "quote.csv", uncompressedSize, encrypted: false }], opening: null, opened: null, refused: null },
    });
    expect(checkFrameMessage(archive(-1))).not.toBeNull();
    expect(checkFrameMessage(archive(1024))).not.toBeNull();
    expect(checkFrameMessage(archive(-2))).toBeNull();
  });

  it("name an archive's refusal only with the four known keys", () => {
    const archive = (refused: unknown) => ({ type: "state", session: 0, key: "archive", value: { members: [], opening: null, opened: null, refused } });
    expect(checkFrameMessage(archive({ key: "archive_no_reader" }))).not.toBeNull();
    expect(checkFrameMessage(archive({ key: "error" }))).toBeNull();
  });
});

describe("links", () => {
  it("are absolute http(s) URLs, normalised", () => {
    expect(linkTarget("https://example.com/a b")).toBe("https://example.com/a%20b");
    expect(linkTarget("HTTP://EXAMPLE.com")).toBe("http://example.com/");
    for (const u of ["javascript:alert(1)", " javascript:alert(1)", "/a", "a.html", "data:,x", "blob:https://x/1", "file:///x", "mailto:a@b.c"]) expect(linkTarget(u), u).toBeNull();
  });

  it("is refused with credentials in it, as a Markdown link's is", () => {
    for (const u of ["https://bank.example@evil.example/", "https://user:pass@example.com/", "http://:x@example.com/"]) expect(linkTarget(u), u).toBeNull();
  });

  it("may also be followed to the mail program, which no source may be", () => {
    expect(followTarget("mailto:a@b.c")).toBe("mailto:a@b.c");
    expect(followTarget("https://example.com/")).toBe("https://example.com/");
    for (const u of ["mailto:", "javascript:alert(1)", "tel:+123", "https://bank.example@evil.example/"]) expect(followTarget(u), u).toBeNull();
    // An address of a file to show or read is never one.
    const file = { name: "a.pdf", type: "", path: "a.pdf", format: "pdf" };
    expect(checkReplace({ type: "replace", call: 1, generation: 1, file, source: { kind: "url", url: "mailto:a@b.c" } }, BUILTIN_ORDER)).toBeNull();
  });
});

describe("names from the frame", () => {
  const hidden = ["\u{202e}", "\u{202a}", "\u{2066}", "\u{2069}", "\u{200f}", "\u{61c}", "\u{2028}", "\u{7}", "\u{85}"];
  it("show controls and bidirectional characters as U+FFFD, wherever the host shows them", () => {
    for (const c of hidden) {
      const name = `invoice${c}fdp.exe`;
      const shown = "invoice\u{fffd}fdp.exe";
      const member = { index: 0, name, uncompressedSize: 1, encrypted: false };
      const archive = checkFrameMessage({
        type: "state",
        session: 0,
        key: "archive",
        value: { members: [member], opening: null, opened: { member, name, format: null, session: 1 }, refused: null },
      });
      expect(archive?.type === "state" && archive.value, JSON.stringify(c)).toEqual({
        members: [{ ...member, name: shown }],
        opening: null,
        opened: { member: { ...member, name: shown }, name: shown, format: null, session: 1 },
        refused: null,
      });
      const state = (key: string, value: unknown) => {
        const m = checkFrameMessage({ type: "state", session: 0, key, value });
        return m?.type === "state" ? m.value : null;
      };
      expect(state("layers", { kind: "layers", items: [{ id: name, name, color: "#000", visible: true }] })).toEqual({ kind: "layers", items: [{ id: name, name: shown, color: "#000", visible: true }] });
      expect(state("sheets", { items: [{ index: 0, name }], current: 0 })).toEqual({ items: [{ index: 0, name: shown }], current: 0 });
      expect(state("storeys", { items: [{ id: "1", name, elevation: null, visible: true }] })).toEqual({ items: [{ id: "1", name: shown, elevation: null, visible: true }] });
      expect(state("layouts", { items: [{ id: "1", name, isModel: false }], current: "1" })).toEqual({ items: [{ id: "1", name: shown, isModel: false }], current: "1" });
      expect(state("outline", [{ title: name, page: 1, depth: 0, offset: null }])).toEqual([{ title: shown, page: 1, depth: 0, offset: null }]);
      expect(state("selection", { name, category: name, storey: name })).toEqual({ name: shown, category: shown, storey: shown });
      expect(state("warnings", [{ key: "fonts", count: 1, names: [name] }])).toEqual([{ key: "fonts", count: 1, names: [shown] }]);
    }
    // Other text, right to left included, is as it came.
    expect(checkFrameMessage({ type: "state", session: 0, key: "sheets", value: { items: [{ index: 0, name: "ميزانية 2024 Ü" }], current: 0 } })).toEqual({
      type: "state",
      session: 0,
      key: "sheets",
      value: { items: [{ index: 0, name: "ميزانية 2024 Ü" }], current: 0 },
    });
  });
});

describe("reads and the policy the frame reports", () => {
  it("are whole numbers, checked for shape only: the host judges the range", () => {
    expect(checkFrameMessage({ type: "read", id: 1, generation: 0, offset: 0, length: 10, extra: 1 })).toEqual({ type: "read", id: 1, generation: 0, offset: 0, length: 10 });
    for (const [offset, length] of [
      [-1, 10],
      [0.5, 10],
      [2 ** 60, 1],
      ["0", 1],
      [0, Infinity],
      [0, NaN],
    ]) {
      expect(checkFrameMessage({ type: "read", id: 1, generation: 0, offset, length }), `${offset} ${length}`).toBeNull();
    }
    expect(checkFrameMessage({ type: "cancel", id: 3 })).toEqual({ type: "cancel", id: 3 });
    expect(checkFrameMessage({ type: "cancel", id: "3" })).toBeNull();
  });

  it("ask for a file of the tree by its path, or are null", () => {
    expect(checkFrameMessage({ type: "fetch", id: 4, path: "a/b.dwg", extra: 1 })).toEqual({ type: "fetch", id: 4, path: "a/b.dwg" });
    for (const m of [{ id: "4", path: "a" }, { id: -1, path: "a" }, { id: 4 }, { id: 4, path: 7 }, { id: 4, path: "x".repeat(MAX_PATH + 1) }]) {
      expect(checkFrameMessage({ type: "fetch", ...m }), JSON.stringify(m).slice(0, 40)).toBeNull();
    }
  });

  it("come as lists of sources, or null", () => {
    const policy = { script: ["'self'"], connect: ["'self'", "https://a.test"], img: [], media: ["blob:"] };
    expect(checkFrameMessage({ type: "ready", protocol: PROTOCOL, policy, formats: null })).toEqual({ type: "ready", protocol: PROTOCOL, policy, formats: null });
    expect(checkFrameMessage({ type: "ready", protocol: PROTOCOL, policy: null, formats: null })).toEqual({ type: "ready", protocol: PROTOCOL, policy: null, formats: null });
    expect(checkFrameMessage({ type: "ready", protocol: PROTOCOL, formats: null })).toBeNull();
    expect(checkFrameMessage({ type: "ready", protocol: PROTOCOL, policy: { ...policy, media: ["<b>"] }, formats: null })).not.toBeNull();
    expect(checkFrameMessage({ type: "ready", protocol: PROTOCOL, policy: { ...policy, media: ["a b"] }, formats: null })).toBeNull();
    expect(checkFrameMessage({ type: "ready", protocol: PROTOCOL, policy: { ...policy, img: "x" }, formats: null })).toBeNull();
  });

  it("say which formats the frame was published for, as known ones, or null for all", () => {
    const ready = (formats: unknown) => checkFrameMessage({ type: "ready", protocol: PROTOCOL, policy: null, formats });
    expect(ready(["pdf", "image"])).toEqual({ type: "ready", protocol: PROTOCOL, policy: null, formats: ["pdf", "image"] });
    // A name it does not know is dropped, as in an `open`.
    expect(ready(["pdf", "nope", 4])).toEqual({ type: "ready", protocol: PROTOCOL, policy: null, formats: ["pdf"] });
    expect(ready([])).toEqual({ type: "ready", protocol: PROTOCOL, policy: null, formats: [] });
    for (const bad of [undefined, "pdf", {}, 1, Array.from({ length: 200 }, () => "pdf")]) expect(ready(bad), JSON.stringify(bad)?.slice(0, 30)).toBeNull();
  });
});

describe("what the frame takes from the host", () => {
  const blob = new Blob(["x"]);
  const open = (over: Record<string, unknown> = {}) => ({
    type: "open",
    formats: ["pdf", "dwg"],
    file: { name: "a.pdf", type: "", path: "a.pdf", format: null },
    source: { kind: "blob", blob },
    options: {},
    ...over,
  });

  it("is an open with a blob, and formats it knows", () => {
    expect(checkOpen(open(), BUILTIN_ORDER)).toMatchObject({ formats: ["pdf", "dwg"], file: { name: "a.pdf", format: null }, source: { kind: "blob", blob } });
    expect(checkOpen(open({ formats: ["pdf", "evil"] }), BUILTIN_ORDER)?.formats).toEqual(["pdf"]);
    expect(checkOpen(open({ source: { kind: "blob", blob: "x" } }), BUILTIN_ORDER)).toBeNull();
    expect(checkOpen(open({ blob, source: undefined }), BUILTIN_ORDER)).toBeNull();
    expect(checkOpen(open({ file: { name: "a", type: "", path: "a", format: "evil" } }), BUILTIN_ORDER)).toBeNull();
  });

  it("is an open with the file's highlights, each well formed, the others left out", () => {
    const box = { x: 0.1, y: 0.2, width: 0.3, height: 0.05 };
    const highlights = [
      { id: "a", text: "prix", page: 2, label: "Prix", color: "rgb(255 0 0 / 0.4)" },
      { id: "b", page: 1, rects: [box, { x: "1" }] },
      // No id; a colour that would load a URL; a page that is none; boxes with no page; a quote past the limit.
      { text: "x" },
      { id: "c", text: "x", color: "url(https://x.test/leak)" },
      { id: "d", text: "x", page: 0 },
      { id: "e", rects: [box] },
      { id: "f", text: "x".repeat(MAX_HIGHLIGHT_TEXT + 1) },
      null,
    ];
    const checked = checkOpen(open({ highlights, focusHighlight: "b" }), BUILTIN_ORDER)!;
    expect(checked.highlights).toEqual([
      { id: "a", text: "prix", page: 2, label: "Prix", color: "rgb(255 0 0 / 0.4)" },
      { id: "b", page: 1, rects: [box] },
    ]);
    expect(checked.focusHighlight).toBe("b");
    expect("highlights" in checkOpen(open({ highlights: "all" }), BUILTIN_ORDER)!).toBe(false);
    expect(checkHighlights(new Array(MAX_HIGHLIGHTS + 1).fill({ id: "a", text: "x" }))).toBeUndefined();
  });

  it("is an open that lists the files around it, within the limits, or null", () => {
    const tree = { path: "a/a.dwg", paths: ["a/a.dwg", "a/b.dwg"] };
    expect(checkOpen(open({ tree: { ...tree, extra: 1 } }), BUILTIN_ORDER)?.tree).toEqual(tree);
    expect("tree" in checkOpen(open(), BUILTIN_ORDER)!).toBe(false);
    for (const bad of [{ path: 1, paths: [] }, { path: "a", paths: "b" }, { path: "a", paths: [1] }, { path: "a", paths: new Array(TREE.maxPaths + 1).fill("a") }, { path: "a", paths: ["x".repeat(MAX_PATH + 1)] }, "a", null]) {
      expect(checkOpen(open({ tree: bad }), BUILTIN_ORDER), JSON.stringify(bad)?.slice(0, 40)).toBeNull();
    }
  });

  it("is an open with an http(s) URL, or a size and the first bytes", () => {
    expect(checkOpen(open({ source: { kind: "url", url: "https://media.test/a.mp4" } }), BUILTIN_ORDER)?.source).toEqual({ kind: "url", url: "https://media.test/a.mp4" });
    for (const url of ["javascript:alert(1)", "/a.mp4", "blob:https://x/1"]) expect(checkOpen(open({ source: { kind: "url", url } }), BUILTIN_ORDER), url).toBeNull();
    const head = new ArrayBuffer(READS.head);
    expect(checkOpen(open({ source: { kind: "ranges", size: 1e6, head } }), BUILTIN_ORDER)?.source).toEqual({ kind: "ranges", size: 1e6, head });
    expect(checkOpen(open({ source: { kind: "ranges", size: 10, head: new ArrayBuffer(10) } }), BUILTIN_ORDER)).not.toBeNull();
    expect(checkOpen(open({ source: { kind: "ranges", size: 1e6, head: new ArrayBuffer(10) } }), BUILTIN_ORDER)).toBeNull();
    expect(checkOpen(open({ source: { kind: "ranges", size: 0, head: new ArrayBuffer(0) } }), BUILTIN_ORDER)).toBeNull();
  });

  it("answers a read with bytes or a known refusal", () => {
    const data = new ArrayBuffer(4);
    expect(checkBytes({ type: "bytes", id: 2, data })).toEqual({ type: "bytes", id: 2, data });
    expect(checkBytes({ type: "bytes", id: 2, error: "refused" })).toEqual({ type: "bytes", id: 2, error: "refused" });
    expect(checkBytes({ type: "bytes", id: 2, error: "other" })).toBeNull();
    expect(checkBytes({ type: "bytes", id: -2, data })).toBeNull();
  });

  it("keeps known options of the right type, and drops the rest", () => {
    expect(
      checkOptions({
        pdf: { maxZoom: 4, minZoom: "1", prerenderMargin: "50%" },
        cad: { ground: "dark", colors: { light: "#fff", dark: "url(x)" }, timeoutMs: Infinity, maxDecompressedBytes: 1e8, maxEntities: 5e5 },
        image: { maxDecodeBytes: 1e6, detail: () => null },
        ifc: { highlight: "red" },
        evil: {},
      }),
    ).toEqual({ pdf: { maxZoom: 4, prerenderMargin: "50%" }, cad: { ground: "dark", maxDecompressedBytes: 1e8, maxEntities: 5e5 }, image: { maxDecodeBytes: 1e6 }, ifc: {} });
    expect(checkOptions({ cad: { maxDecompressedBytes: "1e8", maxEntities: "5e5" } })).toEqual({ cad: {} });
    expect(checkOptions({ cad: { monochrome: true, lineweights: "always" } })).toEqual({ cad: { monochrome: true, lineweights: "always" } });
    expect(checkOptions({ cad: { monochrome: "yes", lineweights: "thick" } })).toEqual({ cad: {} });
    // The IFC and STL engine's limits reach the frame's plugins.
    expect(checkOptions({ ifc: { timeoutMs: 5000, maxTriangles: 1e6, more: 1 }, model: { maxTriangles: "9", timeoutMs: 10, maxBufferBytes: 0 } })).toEqual({
      ifc: { timeoutMs: 5000, maxTriangles: 1e6 },
      model: { timeoutMs: 10, maxBufferBytes: 0 },
    });
    expect(checkOptions({ model: { maxBufferBytes: "1e9" } })).toEqual({ model: {} });
    // So do the point cloud's and the textures' (0 lifts a limit, so it passes), and only as numbers.
    expect(checkOptions({ model: { maxPoints: 5e6, maxTextureBytes: 1e8, maxTextureSize: 2048, maxTextures: 0 } })).toEqual({
      model: { maxPoints: 5e6, maxTextureBytes: 1e8, maxTextureSize: 2048, maxTextures: 0 },
    });
    expect(checkOptions({ model: { maxPoints: "5", maxTextureBytes: null, maxTextureSize: Number.NaN, maxTextures: Infinity } })).toEqual({ model: {} });
    // The arrows a canvas takes reach the frame's three canvas plugins; any other word is dropped.
    expect(checkOptions({ cad: { arrowKeys: "vertical" }, ifc: { arrowKeys: "all" }, model: { arrowKeys: "vertical" } })).toEqual({
      cad: { arrowKeys: "vertical" },
      ifc: { arrowKeys: "all" },
      model: { arrowKeys: "vertical" },
    });
    expect(checkOptions({ cad: { arrowKeys: "horizontal" }, ifc: { arrowKeys: 1 }, model: { arrowKeys: "" } })).toEqual({ cad: {}, ifc: {}, model: {} });
    // So do the keyboard switch and the wheel's value.
    expect(checkOptions({ cad: { keyboard: false, wheel: "page" }, ifc: { keyboard: true, wheel: "pan" }, model: { keyboard: false, wheel: "zoom" } })).toEqual({
      cad: { keyboard: false, wheel: "page" },
      ifc: { keyboard: true, wheel: "pan" },
      model: { keyboard: false, wheel: "zoom" },
    });
    expect(checkOptions({ cad: { keyboard: "off", wheel: "scroll" }, ifc: { keyboard: 0, wheel: 1 }, model: { keyboard: null, wheel: "" } })).toEqual({ cad: {}, ifc: {}, model: {} });
    // The text kinds and extensions: the names of TEXT_KINDS, and the extensions among those kinds'; the rest is dropped.
    expect(checkOptions({ text: { kinds: ["plain", "markdown"], extensions: [".txt", ".md"] } })).toEqual({ text: { kinds: ["plain", "markdown"], extensions: [".txt", ".md"] } });
    expect(checkOptions({ text: { kinds: ["plain", "yaml", 3, "plain"], extensions: [".md", ".txt", "txt", ".", 1] } })).toEqual({ text: { kinds: ["plain"], extensions: [".txt"] } });
    expect(checkOptions({ text: { kinds: "plain", extensions: ".txt" } })).toEqual({ text: {} });
    expect(checkOptions({ text: { extensions: [".md"] } })).toEqual({ text: { extensions: [".md"] } });
    expect(checkOptions({ text: { kinds: ["json"], extensions: [".txt"] } })).toEqual({ text: { kinds: ["json"], extensions: [] } });
    expect(checkOptions({ text: "plain" })).toEqual({});
    // The images' wheel is the same word, beside their wheelStep.
    for (const wheel of ["zoom", "pan", "page"]) expect(checkOptions({ image: { wheel, wheelStep: 0.1 } })).toEqual({ image: { wheel, wheelStep: 0.1 } });
    expect(checkOptions({ image: { wheel: "scroll" } })).toEqual({ image: {} });
    expect(checkOptions({ image: { wheel: 1 } })).toEqual({ image: {} });
    expect(checkOptions({ pdf: { prerenderMargin: "1px; }" } })).toEqual({ pdf: {} });
    expect(checkOptions({ conversion: { timeoutMs: 60_000, baseUrl: "https://evil.test/" } })).toEqual({ conversion: { timeoutMs: 60_000 } });
    expect(checkOptions({ conversion: { timeoutMs: "1" } })).toEqual({ conversion: {} });
    expect(checkOptions({ conversion: { converter: "external" } })).toEqual({ conversion: { converter: "external" } });
    expect(checkOptions({ conversion: { converter: "excel" } })).toEqual({ conversion: {} });
    // One per converted format: the others, and any other word, are dropped.
    expect(checkOptions({ conversion: { converter: { doc: "exav", odt: "nope", pdf: "exav", __proto__: "exav", xls: "external" } } })).toEqual({ conversion: { converter: { doc: "exav", xls: "external" } } });
    // The external converter: a package name the manifest lists, a path or an http(s) URL; nothing else.
    for (const ok of ["@acme/to-pdf", "to-pdf", "/conv/index.js", "./conv/index.js", "https://converter.example.com/index.js"]) {
      expect(checkOptions({ conversion: { externalConverter: ok } }), ok).toEqual({ conversion: { externalConverter: ok } });
    }
    for (const bad of ["javascript:alert(1)", "data:text/javascript,1", "@Acme/To PDF", "a b", "", "x".repeat(600), "/a\nb", 5, null]) {
      expect(checkOptions({ conversion: { externalConverter: bad } }), String(bad)).toEqual({ conversion: {} });
    }
  });

  it("drops the keys that reach a prototype, and functions, at every level", () => {
    // Parsed, so that `__proto__` is a key of its own, as it is in a message.
    const evil = JSON.parse(
      '{"__proto__":{"polluted":1},"constructor":{"prototype":{"polluted":1}},"prototype":{"polluted":1},"sniff":{"bytes":7,"__proto__":{"polluted":1}},"pdf":{"maxZoom":4,"__proto__":{"polluted":1},"constructor":{"polluted":1},"prototype":{"polluted":1}}}',
    );
    const out = checkOptions(evil);
    expect(out).toEqual({ pdf: { maxZoom: 4 }, sniff: { bytes: 7 } });
    for (const o of [out, out.pdf!, out.sniff!]) for (const key of ["__proto__", "constructor", "prototype", "polluted"]) expect(Object.hasOwn(o, key), key).toBe(false);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    const fn = () => 1;
    expect(checkOptions({ pdf: { maxZoom: fn }, image: { detail: fn }, cad: { colors: fn }, media: { controls: fn }, sniff: { bytes: fn }, conversion: fn })).toEqual({ pdf: {}, image: {}, cad: {}, media: {}, sniff: {} });
  });

  it("takes the detection's timeout and size, 0 included, and no other number", () => {
    expect(checkOptions({ sniff: { timeoutMs: 0, bytes: 0 } })).toEqual({ sniff: { timeoutMs: 0, bytes: 0 } });
    expect(checkOptions({ sniff: { timeoutMs: 1500.5, bytes: 4096 } })).toEqual({ sniff: { timeoutMs: 1500.5, bytes: 4096 } });
    expect(checkOptions({ sniff: { timeoutMs: -1, bytes: 1.5 } })).toEqual({ sniff: {} });
    expect(checkOptions({ sniff: { timeoutMs: Infinity, bytes: Number.NaN } })).toEqual({ sniff: {} });
  });

  it("is a command of a known target with few arguments", () => {
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "layers", action: "setAll", args: [true] })).not.toBeNull();
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "drag", action: "choose", args: ["pan"] })).not.toBeNull();
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "image", action: "x", args: [] })).toBeNull();
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "zoom", action: "fit", args: [1, 2, 3, 4, 5] })).toBeNull();
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "media", action: "seek", args: [3] })).not.toBeNull();
    expect(checkCommand({ type: "command", call: 1, session: 0, target: "sheets", action: "select", args: [1] })).not.toBeNull();
  });

  it("takes a player's controls as an option, and nothing else of it", () => {
    expect(checkOptions({ media: { controls: "none", autoplay: true } })).toEqual({ media: { controls: "none" } });
    expect(checkOptions({ media: { controls: "hidden" } })).toEqual({ media: {} });
  });

  it("takes the theme's known properties when their value is of their kind", () => {
    const head = new ArrayBuffer(3);
    const theme = {
      tokens: {
        "--exav-viewer-text": "rgb(1 2 3)",
        "--exav-viewer-panel": "url(https://x.test/a.png)",
        "--exav-viewer-surface": "var(--x)",
        "--exav-viewer-radius": "6px",
        "--exav-viewer-tap": "expression(1)",
        "--exav-viewer-font": "Marianne, sans-serif",
        "--exav-viewer-accent": "oklch(0.5 0.1 250)",
        "--evil": "#fff",
      },
      scheme: "dark",
    };
    const m = checkOpen({ type: "open", formats: ["pdf"], file: { name: "a.pdf", type: "", path: "a.pdf", format: "pdf" }, source: { kind: "ranges", size: 3, head }, options: {}, theme }, BUILTIN_ORDER);
    expect(m?.theme).toEqual({
      tokens: { "--exav-viewer-text": "rgb(1 2 3)", "--exav-viewer-radius": "6px", "--exav-viewer-font": "Marianne, sans-serif", "--exav-viewer-accent": "oklch(0.5 0.1 250)" },
      scheme: "dark",
    });
    expect(checkThemeMessage({ type: "theme", theme: { tokens: { "--exav-viewer-font": "x; background: url(y)" }, scheme: "dim" } })).toEqual({ type: "theme", theme: { tokens: {}, scheme: null } });
  });

  it("draws a page of a request whose options are well formed, and no other", () => {
    const options = { width: 800, height: 600, region: { x: 0.1, y: 0.2, width: 0.5, height: 0.5 }, fit: "cover", background: "#fff" };
    expect(checkRaster({ type: "raster", id: 1, session: 0, page: 2, options })).toEqual({ type: "raster", id: 1, session: 0, page: 2, options });
    expect(checkRaster({ type: "raster", id: 1, session: 0, page: 2, options: { longEdge: 300, region: "current" } })?.options).toEqual({ longEdge: 300, region: "current" });
    // A camera, as a model's region.
    const camera = { position: [1, 2, 3], target: [0, 0, 0], projection: { type: "perspective", fov: 50 }, aspect: 1.5 };
    expect(checkRaster({ type: "raster", id: 1, session: 0, page: 1, options: { longEdge: 10, region: camera } })?.options.region).toEqual(camera);
    const bad: Record<string, unknown>[] = [
      { longEdge: 0 },
      { longEdge: Infinity },
      { width: NaN },
      { height: -1 },
      { longEdge: 1e12 },
      { longEdge: 10, region: { x: 0, y: 0, width: 0, height: 1 } },
      { longEdge: 10, region: { x: NaN, y: 0, width: 1, height: 1 } },
      { longEdge: 10, region: "all" },
      { longEdge: 10, region: { ...camera, projection: { type: "perspective", fov: 180 } } },
      { longEdge: 10, region: { ...camera, position: [1, 2] } },
      { longEdge: 10, fit: "stretch" },
      { longEdge: 10, lineweight: "thick" },
      { longEdge: 10, layout: "x".repeat(2000) },
      { longEdge: 10, background: "url(https://example.test/x)" },
      { longEdge: 10, background: "red; background: url(x)" },
    ];
    for (const options of bad) expect(checkRaster({ type: "raster", id: 1, session: 0, page: 1, options }), JSON.stringify(options)).toBeNull();
    expect(checkRaster({ type: "raster", id: 1, session: 0, page: 0, options: { longEdge: 100 } })).toBeNull();
    expect(checkRaster({ type: "raster", id: -1, session: 0, page: 1, options: { longEdge: 100 } })).toBeNull();
    expect(checkRaster({ type: "raster", id: 1, session: 0, page: 1 })).toBeNull();
  });

  it("owes an answer to a raster it refuses when it has a number, and to no other message", () => {
    const refused = (m: unknown) => refusedRasterId(m);
    expect(refused({ type: "raster", id: 7, session: 0, page: 1, options: { longEdge: -5 } })).toBe(7);
    expect(refused({ type: "raster", id: 7, session: 0, page: 0, options: { longEdge: 100 } })).toBe(7);
    expect(refused({ type: "raster", id: 7, session: 0, page: 1 })).toBe(7);
    expect(refused({ type: "raster", id: 7, session: "0", page: 1, options: { longEdge: 100 } })).toBe(7);
    // One that checks is answered by the drawing; no number, nobody to answer; not a raster, not ours.
    expect(refused({ type: "raster", id: 7, session: 0, page: 1, options: { longEdge: 100 } })).toBeNull();
    expect(refused({ type: "raster", id: -1, session: 0, page: 1, options: { longEdge: -5 } })).toBeNull();
    expect(refused({ type: "raster", session: 0, page: 1, options: {} })).toBeNull();
    expect(refused({ type: "unraster", id: 7 })).toBeNull();
    expect(refused(null)).toBeNull();
  });

  it("follows a store on request, for the stores that are followed so", () => {
    expect(checkWatch({ type: "watch", session: 0, key: "viewport" })).toEqual({ type: "watch", session: 0, key: "viewport" });
    expect(checkWatch({ type: "unwatch", session: 3, key: "viewport", extra: 1 })).toEqual({ type: "unwatch", session: 3, key: "viewport" });
    for (const bad of [
      { type: "watch", session: 0, key: "zoom" },
      { type: "watch", session: 0, key: "__proto__" },
      { type: "watch", session: -1, key: "viewport" },
      { type: "watch", key: "viewport" },
      { type: "watching", session: 0, key: "viewport" },
    ])
      expect(checkWatch(bad), JSON.stringify(bad)).toBeNull();
    expect(checkWatch("watch")).toBeNull();
  });

  it("stops a picture by its number, and takes the next document with its file and generation", () => {
    expect(checkUnraster({ type: "unraster", id: 4 })).toEqual({ type: "unraster", id: 4 });
    expect(checkUnraster({ type: "unraster", id: 1.5 })).toBeNull();
    const file = { name: "a.pdf", type: "", path: "a.pdf", format: "pdf" };
    const source = { kind: "blob", blob: new Blob(["x"]) };
    expect(checkReplace({ type: "replace", call: 3, generation: 1, file, source }, BUILTIN_ORDER)).toEqual({ type: "replace", call: 3, generation: 1, file, source });
    // Generation 0 is the document `open` gave.
    expect(checkReplace({ type: "replace", call: 3, generation: 0, file, source }, BUILTIN_ORDER)).toBeNull();
    expect(checkReplace({ type: "replace", call: 3, generation: 1, file: { ...file, format: "nope" }, source }, BUILTIN_ORDER)).toBeNull();
    expect(checkReplace({ type: "replace", call: 3, generation: 1, file, source: { kind: "url", url: "javascript:alert(1)" } }, BUILTIN_ORDER)).toBeNull();
    expect(checkReplace({ type: "replace", call: 3, generation: 1, file: { ...file, name: "x".repeat(5000) }, source }, BUILTIN_ORDER)).toBeNull();
  });

  it("owes an answer to an open or a replacement it refuses, and to no other message", () => {
    const file = { name: "a.pdf", type: "", path: "a.pdf", format: "pdf" };
    const source = { kind: "blob", blob: new Blob(["x"]) };
    // A signed address past the longest the frame takes.
    const long = { kind: "url", url: `https://files.test/a.pdf?sig=${"x".repeat(3000)}` };
    expect(refusedReplaceCall({ type: "replace", call: 3, generation: 1, file, source: long }, BUILTIN_ORDER)).toBe(3);
    expect(refusedReplaceCall({ type: "replace", call: 3, generation: 1, file, source }, BUILTIN_ORDER)).toBeNull();
    expect(refusedReplaceCall({ type: "replace", generation: 1, file, source: long }, BUILTIN_ORDER)).toBeNull();
    expect(refusedReplaceCall({ type: "command", call: 3 }, BUILTIN_ORDER)).toBeNull();
    const open = { type: "open", formats: ["pdf"], file, source, options: {}, theme: { tokens: {}, scheme: null } };
    expect(checkOpen(open, BUILTIN_ORDER)).not.toBeNull();
    expect(isRefusedOpen(open, BUILTIN_ORDER)).toBe(false);
    expect(isRefusedOpen({ ...open, source: long }, BUILTIN_ORDER)).toBe(true);
    expect(isRefusedOpen({ type: "sniff" }, BUILTIN_ORDER)).toBe(false);
  });

  it("takes the warnings the frame fits to its limits, where the same warnings unfitted drop the message", () => {
    const names = Array.from({ length: 40 }, (_, i) => `${"x".repeat(300)}${i}`);
    const warnings = [{ key: "external_references", count: 40, names }, ...Array.from({ length: 70 }, () => ({ key: "unknown_entities", count: 1 }))];
    const message = (w: unknown) => checkFrameMessage({ type: "controllers", session: 0, values: { warnings: w, zoom: { scale: 1, min: 0, max: 4 } }, statics: {} });
    expect(message(warnings)).toBeNull();
    const fitted = fitWarnings(warnings);
    expect(fitted).toHaveLength(WARNINGS.maxEntries);
    expect(fitted[0]!.names).toHaveLength(WARNINGS.maxNames);
    expect(fitted[0]!.names![0]).toHaveLength(WARNINGS.maxName);
    expect(message(fitted)).toMatchObject({ values: { zoom: { scale: 1 } } });
    // A name cut in a surrogate pair loses the half.
    const emoji = fitWarnings([{ key: "k", count: 1, names: [`${"x".repeat(WARNINGS.maxName - 2)}😀😀`] }])[0]!.names![0]!;
    expect(emoji.length).toBeLessThanOrEqual(WARNINGS.maxName);
    expect(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(emoji)).toBe(false);
  });

  it("keeps the controls of a document of more pages than a list may have items", () => {
    const pictures = { count: 100_001, space: "page", paper: Array.from({ length: 100_001 }, () => [612, 792] as const) } as const;
    const message = (p: unknown) => checkFrameMessage({ type: "controllers", session: 0, values: { pictures: p, zoom: { scale: 1, min: 0, max: 4 } }, statics: {} });
    expect(message(pictures)).toBeNull();
    expect(message(fitSnapshot("pictures", pictures))).toMatchObject({ values: { pictures: { count: 100_000, space: "page" }, zoom: { scale: 1 } } });
    const two = { count: 2, space: "page", paper: [[612, 792], [792, 612]] } as const;
    expect(fitSnapshot("pictures", two as never)).toEqual(two);
  });

  it("keeps the controls of a document with a very large page, a very long page label or a very deep outline", () => {
    const message = (v: Record<string, unknown>) => checkFrameMessage({ type: "controllers", session: 0, values: { ...v, zoom: { scale: 1, min: 0, max: 4 } }, statics: {} });
    const cases = [
      ["pictures", { count: 2, space: "page", paper: [[612, 792], [14_400 * 1000, 792]] }, { count: 2, space: "page" }],
      ["pages", { unit: "page", current: 1, total: 2, label: "A".repeat(MAX_TEXT + 1) }, { unit: "page", current: 1, total: 2, label: `${"A".repeat(MAX_TEXT - 1)}…` }],
      ["outline", [{ title: "t", page: 1, depth: 65, offset: null }], [{ title: "t", page: 1, depth: 64, offset: null }]],
    ] as const;
    for (const [key, value, fitted] of cases) {
      expect(message({ [key]: value }), key).toBeNull();
      expect(message({ [key]: fitSnapshot(key, value as never) }), key).toMatchObject({ values: { [key]: fitted, zoom: { scale: 1 } } });
    }
    expect(fitSnapshot("pages", null)).toBeNull();
  });

  it("takes a tab's colour and that its sheet is hidden, a slide's notes, and printed pages of another number", () => {
    const state = (key: string, value: unknown) => {
      const m = checkFrameMessage({ type: "state", session: 0, key, value });
      return m?.type === "state" ? m.value : null;
    };
    const tabs = { items: [{ index: 0, name: "A", hidden: true, color: "#12abEF" }, { index: 1, name: "B" }], current: 1 };
    expect(state("sheets", tabs)).toEqual(tabs);
    expect(state("sheets", { items: [{ index: 0, name: "A", color: "red;background:url(x)" }], current: 0 })).toBeNull();
    expect(state("pages", { unit: "slide", current: 1, total: 2, notes: "a\nb\u202e" })).toEqual({ unit: "slide", current: 1, total: 2, notes: "a\nb\u{fffd}" });
    expect(state("pages", { unit: "slide", current: 1, total: 2, notes: "x".repeat(32_768) })).toBeNull();
    expect((fitSnapshot("pages", { unit: "slide", current: 1, total: 2, notes: "x".repeat(40_000) }) as { notes: string }).notes.length).toBe(32_767);
    const printed = { count: 1, space: "page", printed: [[595, 842], [842, 595]] };
    expect(state("pictures", printed)).toEqual(printed);
    expect(state("pictures", { ...printed, printed: [[595, "842pt}"]] })).toBeNull();
    expect(state("pictures", { ...printed, paper: printed.printed })).toBeNull();
  });

  it("takes what the selected cell holds, its lines kept, cut to what a cell may hold", () => {
    const state = (selected: unknown) => {
      const m = checkFrameMessage({ type: "state", session: 0, key: "sheets", value: { items: [], current: 0, selected } });
      return m?.type === "state" ? (m.value as Snapshots["sheets"]).selected : null;
    };
    expect(state({ range: "B2", text: "a\nb\u202ec", formula: "A1&\"\u202e\"", copies: true, more: 1 })).toEqual({ range: "B2", text: "a\nb\u{fffd}c", formula: "A1&\"\u{fffd}\"", copies: true });
    const long = { range: "B2", text: "x".repeat(40_000), formula: "y".repeat(40_000), copies: false };
    expect(state(long)).toBeNull();
    const fitted = fitSnapshot("sheets", { items: [], current: 0, selected: long }).selected!;
    expect([fitted.text.length, fitted.formula!.length]).toEqual([32_767, 32_767]);
    expect(state(fitted)).toEqual(fitted);
    for (const bad of [{ range: "B2", text: "a" }, { range: "B".repeat(22), text: "a", copies: true }, { range: "B2", text: 1, copies: true }, { range: "B2", text: "a", formula: 1, copies: true }]) expect(state(bad)).toBeNull();
  });

  it("takes a document's names the frame fits to its limits, where the same names unfitted drop the message", () => {
    const long = "n".repeat(MAX_TEXT + 500);
    const values = {
      outline: [{ title: long, page: 1, depth: 0, offset: null }],
      layers: { kind: "layers", items: [{ id: "0", name: long, color: "rgb(1 2 3)", visible: true }, { id: long, name: "lost", color: "rgb(1 2 3)", visible: true }] },
      storeys: { items: [{ id: "s", name: long, elevation: null, visible: true }] },
      layouts: { items: [{ id: "M", name: long, isModel: true }], current: long },
      sheets: { items: [{ index: 0, name: long }], current: 0 },
      selection: { name: long, category: long, storey: long },
    } as const;
    const message = (v: Record<string, unknown>) => checkFrameMessage({ type: "controllers", session: 0, values: { ...v, zoom: { scale: 1, min: 0, max: 4 } }, statics: {} });
    for (const [key, value] of Object.entries(values)) {
      expect(message({ [key]: value }), key).toBeNull();
      const fitted = fitSnapshot(key as ControllerKey, value as never);
      expect(message({ [key]: fitted }), key).toMatchObject({ values: { zoom: { scale: 1 } } });
    }
    const layers = fitSnapshot("layers", values.layers as never) as Snapshots["layers"];
    // The layer whose id could not be named back is left out; the other's name is cut.
    expect(layers.items.map((i) => [i.id, i.name.length])).toEqual([["0", MAX_TEXT]]);
  });

  it("names the document a read is for, and answers a replacement", () => {
    expect(checkFrameMessage({ type: "read", id: 5, generation: 2, offset: 10, length: 20 })).toEqual({ type: "read", id: 5, generation: 2, offset: 10, length: 20 });
    expect(checkFrameMessage({ type: "read", id: 5, offset: 10, length: 20 })).toBeNull();
    expect(checkFrameMessage({ type: "read", id: 5, generation: -1, offset: 10, length: 20 })).toBeNull();
    expect(checkFrameMessage({ type: "replaced", call: 3, ok: true })).toEqual({ type: "replaced", call: 3, ok: true });
    expect(checkFrameMessage({ type: "replaced", call: 3, ok: true, kept: true })).toEqual({ type: "replaced", call: 3, ok: true, kept: true });
    expect(checkFrameMessage({ type: "replaced", call: 3, ok: true, kept: 1 })).toBeNull();
    expect(checkFrameMessage({ type: "replaced", call: 3, ok: "yes" })).toBeNull();
    expect(checkFrameMessage({ type: "replaced", ok: true })).toBeNull();
  });

  it("carries the text options to the frame's detection, checked as text() would", () => {
    const file = { name: "a.txt", type: "", path: "a.txt" };
    const head = new ArrayBuffer(4);
    const m = { type: "sniff", call: 2, formats: ["text"], file, source: { kind: "head", head, size: 4 }, sniff: {}, text: { kinds: ["plain", "yaml"], extensions: [".TXT", ".json", "txt", 3] } };
    expect(checkSniff(m, BUILTIN_ORDER)?.text).toEqual({ kinds: ["plain"], extensions: [".txt"] });
    expect(checkSniff({ ...m, text: 3 }, BUILTIN_ORDER)).not.toHaveProperty("text");
    expect(checkSniff({ ...m, text: undefined }, BUILTIN_ORDER)).not.toHaveProperty("text");
  });

  it("is asked what a file is from its first bytes or an http(s) address, and answers a known format or none", () => {
    const file = { name: "a.png", type: "", path: "a.png" };
    const head = new ArrayBuffer(4);
    const m = { type: "sniff", call: 2, formats: ["pdf", "nope"], file, source: { kind: "head", head, size: 9 }, sniff: { timeoutMs: 0, bytes: "x" } };
    expect(checkSniff(m, BUILTIN_ORDER)).toEqual({ type: "sniff", call: 2, formats: ["pdf"], file, source: { kind: "head", head, size: 9 }, sniff: { timeoutMs: 0 } });
    expect(checkSniff({ ...m, source: { kind: "url", url: "https://files.test/a.png" } }, BUILTIN_ORDER)?.source).toEqual({ kind: "url", url: "https://files.test/a.png" });
    // A size short of the bytes, an address that is not http(s), a name too long.
    expect(checkSniff({ ...m, source: { kind: "head", head, size: 3 } }, BUILTIN_ORDER)).toBeNull();
    expect(checkSniff({ ...m, source: { kind: "url", url: "javascript:alert(1)" } }, BUILTIN_ORDER)).toBeNull();
    expect(checkSniff({ ...m, file: { ...file, name: "x".repeat(5000) } }, BUILTIN_ORDER)).toBeNull();
    expect(checkFrameMessage({ type: "sniffed", call: 2, format: "pdf" })).toEqual({ type: "sniffed", call: 2, format: "pdf" });
    expect(checkFrameMessage({ type: "sniffed", call: 2, format: null })).toEqual({ type: "sniffed", call: 2, format: null });
    expect(checkFrameMessage({ type: "sniffed", call: 2, format: "nope" })).toBeNull();
    expect(checkFrameMessage({ type: "sniffed", format: "pdf" })).toBeNull();
  });

  it("takes a ping and its answer, with nothing else in them", () => {
    expect(checkPing({ type: "ping", extra: 1 })).toEqual({ type: "ping" });
    expect(checkPing({ type: "pong" })).toBeNull();
    expect(checkFrameMessage({ type: "pong", extra: 1 })).toEqual({ type: "pong" });
    expect(checkFrameMessage({ type: "ping" })).toBeNull();
  });
});

describe("what the frame says of a player, of sheets and of pictures", () => {
  const MEDIA = { kind: "audio", paused: true, ended: false, currentTime: 1, duration: Infinity, buffered: 2, volume: 0.5, muted: false, rate: 1, waiting: false, blocked: false };
  const state = (key: string, value: unknown) => checkFrameMessage({ type: "state", session: 0, key, value });

  it("is a player's state of numbers in their range", () => {
    // A live stream lasts forever.
    expect(state("media", { ...MEDIA, extra: 1 })).toEqual({ type: "state", session: 0, key: "media", value: MEDIA });
    for (const bad of [{ volume: 2 }, { currentTime: -1 }, { currentTime: NaN }, { duration: NaN }, { rate: 0 }, { rate: 100 }, { kind: "image" }, { paused: "no" }, { blocked: undefined }]) {
      expect(state("media", { ...MEDIA, ...bad }), JSON.stringify(bad)).toBeNull();
    }
  });

  it("is sheets named in text no longer than the limit", () => {
    expect(state("sheets", { items: [{ index: 0, name: "A" }], current: 0 })).not.toBeNull();
    expect(state("sheets", { items: [{ index: 0, name: "x".repeat(MAX_TEXT + 1) }], current: 0 })).toBeNull();
    expect(state("sheets", { items: [{ index: -1, name: "A" }], current: 0 })).toBeNull();
    expect(state("pictures", { count: 3, space: "page" })).toEqual({ type: "state", session: 0, key: "pictures", value: { count: 3, space: "page" } });
    expect(state("pictures", { count: 1.5, space: "page" })).toBeNull();
    expect(state("pictures", { count: 3, space: "world" })).toBeNull();
    expect(state("pictures", { count: 3 })).toBeNull();
  });

  it("is a viewport only in the coordinates its space has", () => {
    const rect = { x: 0.1, y: 0.2, width: 0.5, height: 0.4 };
    expect(state("viewport", null)).toEqual({ type: "state", session: 0, key: "viewport", value: null });
    expect(state("viewport", { space: "page", page: 2, region: rect })).toEqual({ type: "state", session: 0, key: "viewport", value: { space: "page", page: 2, region: rect } });
    expect(state("viewport", { space: "drawing", page: 1, layout: "A1", region: rect })).toMatchObject({ value: { layout: "A1" } });
    const camera = { position: [1, 2, 3], target: [0, 0, 0], up: [0, 0, 1], projection: { type: "orthographic", height: 5 }, aspect: 2 };
    expect(state("viewport", { space: "camera", page: 1, region: camera })).toMatchObject({ value: { space: "camera", region: camera } });
    for (const bad of [
      { space: "camera", page: 1, region: rect },
      { space: "page", page: 1, region: camera },
      { space: "page", page: 0, region: rect },
      { space: "page", page: 1, region: { ...rect, width: -1 } },
      { space: "page", page: 1 },
      { space: "frame", page: 1, region: rect },
      { space: "page", page: 1, layout: "x".repeat(MAX_TEXT + 1), region: rect },
    ]) {
      expect(state("viewport", bad), JSON.stringify(bad)).toBeNull();
    }
  });

  it("is a region of its own kind only: the fields of the other are dropped, and none throws", () => {
    const rect = { x: 0.1, y: 0.2, width: 0.5, height: 0.4 };
    const camera = { position: [1, 2, 3], target: [0, 0, 0], projection: { type: "perspective", fov: 50 }, aspect: 2 };
    const viewport = (space: string, region: unknown) => state("viewport", { space, page: 1, region }) as { value: { region: unknown } } | null;
    // A rectangle that also carries a camera's field, or half of one.
    for (const extra of [{ projection: 1 }, { projection: {} }, { position: [1, 2, 3] }, { projection: camera.projection, position: 7 }]) {
      expect(viewport("page", { ...rect, ...extra })?.value.region, JSON.stringify(extra)).toEqual(rect);
    }
    // A camera that also carries a rectangle's fields, and a projection with more than its own.
    expect(viewport("camera", { ...camera, ...rect })?.value.region).toEqual(camera);
    const junk = { ...camera, projection: { type: "perspective", fov: 50, junk: "x".repeat(10_000), height: 3 } };
    expect(viewport("camera", junk)?.value.region).toEqual(camera);
    expect(viewport("camera", { ...junk, projection: { type: "orthographic", height: 3, fov: 1e9 } })?.value.region).toEqual({ ...camera, projection: { type: "orthographic", height: 3 } });
    // The same in a picture's answer.
    class Bitmap {
      width = 2;
      height = 2;
      close() {}
    }
    vi.stubGlobal("ImageBitmap", Bitmap);
    try {
      const result = checkFrameMessage({ type: "rastered", id: 1, result: { ok: true, bitmap: new Bitmap(), width: 2, height: 2, page: 1, space: "pixels", region: { ...rect, projection: 1 } } });
      expect(result).toMatchObject({ result: { ok: true, region: rect } });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("is a list with no holes, wherever a list is taken", () => {
    // `every`, `map` and `filter` skip the holes of a sparse array, which a message can carry.
    const hole = (...v: unknown[]) => {
      const a = new Array(v.length);
      v.forEach((x, i) => x !== undefined && (a[i] = x));
      return a;
    };
    const warning = (names: unknown) => checkFrameMessage({ type: "state", session: 0, key: "warnings", value: [{ key: "x", count: 1, names }] });
    expect(warning(["a", "b"])).not.toBeNull();
    expect(warning(hole("a", undefined, "b"))).toBeNull();
    expect(checkFrameMessage({ type: "state", session: 0, key: "outline", value: hole(undefined) })).toBeNull();
    const policy = { script: ["'self'"], connect: [], img: [], media: [] };
    expect(checkFrameMessage({ type: "ready", protocol: 8, policy, formats: null })).not.toBeNull();
    expect(checkFrameMessage({ type: "ready", protocol: 8, policy: { ...policy, script: hole("'self'", undefined) }, formats: null })).toBeNull();
    expect(checkFrameMessage({ type: "ready", protocol: 8, policy: null, formats: hole("pdf", undefined) })).toBeNull();
    // A camera's vectors too.
    const camera = { position: [1, 2, 3], target: [0, 0, 0], projection: { type: "perspective", fov: 50 }, aspect: 2 };
    expect(state("viewport", { space: "camera", page: 1, region: camera })).not.toBeNull();
    for (const field of ["position", "target", "up"]) expect(state("viewport", { space: "camera", page: 1, region: { ...camera, [field]: [1, , 3] } }), field).toBeNull();
  });

  it("is a zoom with a finite scale and minimum, and a maximum that is finite or open", () => {
    expect(state("zoom", { scale: 1, min: 0.1, max: Infinity })).not.toBeNull();
    for (const bad of [{ scale: Infinity }, { scale: -Infinity }, { scale: NaN }, { min: -Infinity }, { min: Infinity }, { max: -Infinity }, { max: NaN }]) {
      expect(state("zoom", { scale: 1, min: 0.1, max: 8, ...bad }), JSON.stringify(bad)).toBeNull();
    }
  });

  it("is a picture only when it is a bitmap of a size the host takes", () => {
    class FakeBitmap {
      closed = false;
      constructor(
        public width: number,
        public height: number,
      ) {}
      close() {
        this.closed = true;
      }
    }
    vi.stubGlobal("ImageBitmap", FakeBitmap);
    const rect = { x: 0, y: 0, width: 1, height: 1 };
    const result = (bitmap: unknown, extra: Record<string, unknown> = {}) =>
      checkFrameMessage({ type: "rastered", id: 3, result: { ok: true, bitmap, width: (bitmap as FakeBitmap).width, height: (bitmap as FakeBitmap).height, page: 1, space: "page", region: rect, ...extra } });
    const failed = { type: "rastered", id: 3, result: { ok: false, code: "failed" } };
    try {
      const ok = new FakeBitmap(10, 20);
      expect(result(ok)).toEqual({ type: "rastered", id: 3, result: { ok: true, bitmap: ok, width: 10, height: 20, page: 1, space: "page", region: rect } });
      expect(ok.closed).toBe(false);
      // Past the edge, or past the pixels (both sides under the edge): refused, and freed.
      const huge = new FakeBitmap(MAX_PICTURE_EDGE + 1, 10);
      expect(result(huge)).toEqual(failed);
      expect(huge.closed).toBe(true);
      const wide = new FakeBitmap(MAX_PICTURE_EDGE, Math.floor(MAX_PICTURE_PIXELS / MAX_PICTURE_EDGE) + 1);
      expect(result(wide)).toEqual(failed);
      expect(wide.closed).toBe(true);
      // A size that is not the bitmap's, a region of another kind, a page that is none, a space that is none.
      for (const extra of [{ width: 11 }, { region: { position: [0, 0, 0] } }, { region: undefined }, { page: 0 }, { space: "world" }, { layout: "x".repeat(MAX_TEXT + 1) }, { region: { ...rect, width: 0 } }]) {
        const bitmap = new FakeBitmap(10, 20);
        expect(result(bitmap, extra), JSON.stringify(extra)).toEqual(failed);
        expect(bitmap.closed, JSON.stringify(extra)).toBe(true);
      }
      expect(checkFrameMessage({ type: "rastered", id: 3, result: { ok: true, bitmap: { width: 10, height: 10 }, width: 10, height: 10, page: 1, space: "page", region: rect } })).toEqual(failed);
      // A video frame has no region; the failure keeps its code.
      expect(result(new FakeBitmap(4, 4), { space: "frame", region: undefined })).toMatchObject({ result: { ok: true, space: "frame" } });
      expect(result(new FakeBitmap(4, 4), { space: "frame" })).toEqual(failed);
      expect(checkFrameMessage({ type: "rastered", id: 3, result: { ok: false, code: "too-large" } })).toEqual({ type: "rastered", id: 3, result: { ok: false, code: "too-large" } });
      expect(checkFrameMessage({ type: "rastered", id: 3, result: { ok: false, code: "boom" } })).toEqual(failed);
      // A failure that carries a picture: freed, whether its code is one or not.
      for (const code of ["failed", "boom"]) {
        const sent = new FakeBitmap(4, 4);
        checkFrameMessage({ type: "rastered", id: 3, result: { ok: false, code, bitmap: sent } });
        expect(sent.closed, code).toBe(true);
      }
      // No id: the bitmap is freed all the same.
      const orphan = new FakeBitmap(10, 20);
      expect(checkFrameMessage({ type: "rastered", result: { ok: true, bitmap: orphan } })).toBeNull();
      expect(orphan.closed).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("has the pictures and ports sent along with it closed, wherever they are, and keeps only the picture asked for", () => {
    class Closable {
      closed = false;
      constructor(
        public width = 4,
        public height = 4,
      ) {}
      close() {
        this.closed = true;
      }
    }
    vi.stubGlobal("ImageBitmap", Closable);
    vi.stubGlobal("MessagePort", class extends Closable {});
    const bitmap = () => new Closable();
    const port = () => new (globalThis as unknown as { MessagePort: typeof Closable }).MessagePort();
    try {
      const strays = [bitmap(), port(), bitmap(), bitmap(), port(), bitmap()];
      const [inValue, inPort, inList, inMap, inSet, inKey] = strays;
      const cycle: Record<string, unknown> = { inList: [{ deep: [inList] }] };
      cycle.self = cycle;
      // A message of a type that does not carry them, accepted.
      expect(checkFrameMessage({ type: "pong", extra: inValue, port: inPort, cycle, map: new Map([[inKey, inMap]]), set: new Set([inSet]) })).toEqual({ type: "pong" });
      for (const s of strays) expect(s.closed).toBe(true);
      // Refused messages and messages that are one of them.
      for (const message of [bitmap(), port(), { type: "nothing", b: bitmap() }, { type: "state", session: 0, key: "zoom", value: { scale: NaN }, b: bitmap() }]) {
        const found = message instanceof Closable ? message : (message as { b: Closable }).b;
        expect(checkFrameMessage(message)).toBeNull();
        expect(found.closed).toBe(true);
      }
      // The picture a `rastered` is accepted with stays open; another one beside it does not.
      const rect = { x: 0, y: 0, width: 1, height: 1 };
      const kept = bitmap();
      const other = bitmap();
      const out = checkFrameMessage({ type: "rastered", id: 1, other, result: { ok: true, bitmap: kept, width: 4, height: 4, page: 1, space: "page", region: rect, also: other } });
      expect(out).toMatchObject({ type: "rastered", result: { ok: true } });
      expect([kept.closed, other.closed]).toEqual([false, true]);
      // A nesting of 100000 does not overflow the stack.
      let deep: unknown = bitmap();
      const last = deep as Closable;
      for (let i = 0; i < 100_000; i++) deep = [deep];
      expect(checkFrameMessage({ type: "pong", deep })).toEqual({ type: "pong" });
      expect(last.closed).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("has a page no further than the last", () => {
    const state = (value: unknown) => checkFrameMessage({ type: "state", session: 0, key: "pages", value });
    expect(state({ unit: "page", current: 9, total: 3 })).toEqual({ type: "state", session: 0, key: "pages", value: { unit: "page", current: 3, total: 3 } });
    expect(state({ unit: "slide", current: Number.MAX_SAFE_INTEGER, total: 0 })).toMatchObject({ value: { current: 0, total: 0 } });
    expect(state({ unit: "page", current: 3, total: 3 })).toMatchObject({ value: { current: 3 } });
    expect(state({ unit: "page", current: -1, total: 3 })).toBeNull();
  });

  it("is a key among the navigation keys", () => {
    expect(checkFrameMessage({ type: "key", key: "PageDown", shift: false, repeat: true })).toEqual({ type: "key", key: "PageDown", shift: false, repeat: true });
    for (const key of ["Delete", "Enter", " ", "a", "F5", "Tab"]) expect(checkFrameMessage({ type: "key", key, shift: false, repeat: false }), key).toBeNull();
    expect(checkFrameMessage({ type: "key", key: "Escape", shift: "yes", repeat: false })).toBeNull();
  });
});

describe("the limits on each field", () => {
  const caps = (o: Partial<FrameLimits>) => capsOf(fieldLimits(checkFrameLimits(o)));
  const layer = (i: number, name = "a") => ({ id: String(i), name, color: "#000", visible: true });
  const state = (key: string, value: unknown) => ({ type: "state", session: 0, key, value });
  /** A message with one field of size `n`, for each limit. */
  const built: Record<keyof FieldLimits, { make: (n: number) => unknown; big: number }> = {
    maxTextChars: { make: (n) => state("layers", { kind: "layers", items: [layer(0, "x".repeat(n))] }), big: 5000 },
    maxPathChars: { make: (n) => ({ type: "fetch", id: 1, path: "x".repeat(n) }), big: 5000 },
    maxUrlChars: { make: (n) => ({ type: "link", url: `https://x.test/${"a".repeat(n - 15)}` }), big: 5000 },
    maxListItems: { make: (n) => state("layers", { kind: "layers", items: Array.from({ length: n }, (_, i) => layer(i)) }), big: MAX_ITEMS + 1 },
    maxHighlights: { make: (n) => state("highlights", { items: Array.from({ length: n }, (_, i) => ({ id: String(i), state: "shown", page: null, rects: [] })), current: null }), big: MAX_HIGHLIGHTS + 1 },
    maxWarnings: { make: (n) => state("warnings", Array.from({ length: n }, () => ({ key: "k", count: 1 }))), big: WARNINGS.maxEntries + 1 },
  };

  it.each(Object.keys(built) as (keyof FieldLimits)[])("is taken at the limit %s and refused one past it, with none for 0", (key) => {
    const { make, big } = built[key];
    expect(checkFrameMessage(make(20), caps({ [key]: 20 }))).not.toBeNull();
    expect(checkFrameMessage(make(21), caps({ [key]: 20 }))).toBeNull();
    expect(checkFrameMessage(make(big), caps({ [key]: 0 }))).not.toBeNull();
    // The limits are those of the call, not of the ones after it.
    expect(checkFrameMessage(make(big))).toBeNull();
  });

  it("cut what the frame sends to the limits the host told it, and to the defaults until then", () => {
    const outline = Array.from({ length: 3 }, () => ({ title: "abcdefgh", page: 1, depth: 0, offset: null }));
    const item = (id: string) => ({ id, state: "shown" as const, page: null, rects: [] });
    const warnings = [{ key: "a", count: 1 }, { key: "b", count: 1 }];
    expect(fitSnapshot("outline", outline)).toHaveLength(3);
    useCaps(caps({ maxTextChars: 4, maxListItems: 2, maxHighlights: 1, maxWarnings: 1 }));
    try {
      const fitted = fitSnapshot("outline", outline);
      expect(fitted).toHaveLength(2);
      expect(fitted[0]!.title).toBe("abc…");
      expect(fitSnapshot("highlights", { items: [item("0"), item("1")], current: null }).items).toHaveLength(1);
      expect(fitSnapshot("warnings", warnings)).toHaveLength(1);
    } finally {
      useCaps(capsOf(DEFAULT_FRAME_LIMITS));
    }
  });

  it("is told to the frame as whole numbers, the defaults for what is not", () => {
    const told = { maxTextChars: 7, maxPathChars: 0, maxUrlChars: 9, maxListItems: 1, maxHighlights: 2, maxWarnings: 3 };
    expect(checkFieldLimits(told)).toEqual(told);
    expect(checkFieldLimits({ ...told, maxTextChars: -1, maxPathChars: "9", maxUrlChars: 1.5, maxListItems: Infinity, extra: 1 })).toEqual({
      maxTextChars: MAX_TEXT,
      maxPathChars: MAX_PATH,
      maxUrlChars: 2048,
      maxListItems: MAX_ITEMS,
      maxHighlights: 2,
      maxWarnings: 3,
    });
    expect(checkFieldLimits(null)).toEqual(fieldLimits(DEFAULT_FRAME_LIMITS));
  });
});

describe("the weight of a message", () => {
  it("is 8 for each value, the length of each string and key, and the byte length of each buffer, and its objects and arrays are counted once", () => {
    expect(scan({ a: "xy" })).toMatchObject({ bytes: 8 + 1 + 8 + 2, items: 1 });
    expect(scan([1, [2]])).toMatchObject({ bytes: 8 + 8 + 8 + 8, items: 2 });
    expect(scan({ buffer: new ArrayBuffer(100), view: new Uint8Array(7) })).toMatchObject({ bytes: 8 + 6 + 8 + 100 + 4 + 8 + 7, items: 3 });
    expect(scan(new Map([["k", { v: 1 }]]))).toMatchObject({ bytes: 8 + 8 + 1 + 8 + 1 + 8, items: 2 });
    const same = { v: 1 };
    expect(scan([same, same]).items).toBe(2);
    const cycle: Record<string, unknown> = {};
    cycle.self = cycle;
    expect(scan(cycle)).toMatchObject({ bytes: 8 + 4 + 8, items: 1 });
    // A sparse array of billions of holes.
    const sparse: unknown[] = [];
    sparse.length = 2 ** 32 - 1;
    expect(scan(sparse)).toMatchObject({ bytes: 8, items: 1 });
  });

  it("is a cost for the message, 1 for each object and 1 for each BYTES_PER_WORK bytes, counted no further than the budget", () => {
    const list = Array.from({ length: 100 }, () => ({}));
    const work = WORK_PER_MESSAGE + 101 + (8 + 100 * 8) / BYTES_PER_WORK;
    expect(scan(list)).toMatchObject({ work, items: 101, over: false });
    expect(scan(list, work)).toMatchObject({ over: false });
    expect(scan(list, work - 0.001)).toMatchObject({ over: true });
    const deep = Array.from({ length: 100 }, () => Array.from({ length: 1000 }, () => []));
    expect(scan(deep, WORK_PER_MESSAGE + 5).items).toBe(5);
  });

  it("names an object the protocol never sends, and takes plain objects, arrays, Maps, Sets, buffers and Blobs", () => {
    class ImageData {}
    for (const bad of [new ImageData(), new Date(), new Error("x"), /x/, new String("x")]) expect(scan({ a: [bad] }).foreign).not.toBeNull();
    expect(scan({ a: [Object.create(null), new Map(), new Set(), new ArrayBuffer(1), new Uint8Array(1), new Blob(["x"])] }).foreign).toBeNull();
  });

  it("goes on past the budget, and past an object it refuses, to find what is to close", () => {
    class Closable {
      close() {}
    }
    vi.stubGlobal("ImageBitmap", Closable);
    try {
      const [deep, hung, last] = [new Closable(), new Closable(), new Closable()];
      const foreign = Object.assign(new Date(), { hung });
      // The walk takes the last key first: the budget is spent on `many`, before `deep` is reached.
      const scanned = scan({ deep: [[deep]], foreign: [foreign], many: [...Array.from({ length: 100 }, () => ({})), last] }, WORK_PER_MESSAGE + 3);
      expect(scanned.over).toBe(true);
      expect(new Set(scanned.closable)).toEqual(new Set([deep, hung, last]));
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("cuts an archive's member list and names to the limits, and says how many there are", () => {
    const member = (index: number) => ({ index, name: "abcdefgh", uncompressedSize: 1, encrypted: false });
    const archive = { members: [member(0), member(1), member(2)], opening: null, opened: null, refused: null };
    expect(fitSnapshot("archive", archive)).toEqual(archive);
    useCaps(capsOf(fieldLimits(checkFrameLimits({ maxListItems: 2, maxPathChars: 4 }))));
    try {
      const fitted = fitSnapshot("archive", { ...archive, opened: { member: member(0), name: "abcdefgh", format: null, session: 1 } });
      expect(fitted.members.map((m) => m.name)).toEqual(["abc…", "abc…"]);
      expect(fitted.total).toBe(3);
      expect([fitted.opened!.name, fitted.opened!.member.name]).toEqual(["abc…", "abc…"]);
      expect(checkSnapshot("archive", fitted)).toMatchObject({ total: 3 });
      // Fewer than the members listed is no total.
      expect(checkSnapshot("archive", { ...fitted, total: 1 })).toBeUndefined();
    } finally {
      useCaps(capsOf(DEFAULT_FRAME_LIMITS));
    }
  });

  it("raises the highest page number taken with maxListItems, and does not lower it", () => {
    const page = MAX_ITEMS + 1;
    const viewport = (n: number) => ({ type: "state", session: 0, key: "viewport", value: { space: "page", page: n, region: { x: 0, y: 0, width: 1, height: 1 } } });
    const highlight = (n: number) => ({ id: "a", page: n, text: "t" });
    expect(checkFrameMessage(viewport(page))).toBeNull();
    const raised = capsOf(fieldLimits(checkFrameLimits({ maxListItems: page })));
    expect(checkFrameMessage(viewport(page), raised)).not.toBeNull();
    expect(checkFrameMessage(viewport(page + 1), raised)).toBeNull();
    expect(checkFrameMessage(viewport(MAX_ITEMS), capsOf(fieldLimits(checkFrameLimits({ maxListItems: 2 }))))).not.toBeNull();
    useCaps(raised);
    try {
      expect(fitSnapshot("pictures", { count: page, space: "page" }).count).toBe(page);
      expect(checkSnapshot("pictures", { count: page, space: "page" })).toMatchObject({ count: page });
      expect(checkHighlights([highlight(page)])).toHaveLength(1);
    } finally {
      useCaps(capsOf(DEFAULT_FRAME_LIMITS));
    }
  });
});
