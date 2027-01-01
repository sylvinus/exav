import { describe, expect, it } from "vitest";

import { MAX_FIND_QUERY } from "../core/highlights.js";
import { advanceKey, aimAt, facesAndChars, findText, folded, STROKE_FACE } from "./search.js";
import { TEXT_RECORD_BYTES } from "./renderer/text-layout.js";

interface Run {
  text: string;
  x?: number;
  y?: number;
  /** One cap height of advance and of height. */
  u?: [number, number];
  v?: [number, number];
  h?: number;
  valign?: number;
  /** The layer, in the low half of the record's `attr`. */
  layer?: number;
  /** Text drawn in the stroke font, recorded only to be searched. */
  stroke?: boolean;
  /** The record's face byte (family times four, bold, italic). */
  face?: number;
}

/** The records and strings of a list of runs, as the tessellator writes them. */
function build(runs: Run[]): { records: ArrayBuffer; strings: Uint8Array } {
  const records = new ArrayBuffer(runs.length * TEXT_RECORD_BYTES);
  const view = new DataView(records);
  const parts: Uint8Array[] = [];
  let at = 0;
  runs.forEach((r, i) => {
    const o = i * TEXT_RECORD_BYTES;
    const bytes = new TextEncoder().encode(r.text);
    const { x = 0, y = 0, u = [1, 0], v = [0, 1] } = r;
    [x, y, u[0], u[1], v[0], v[1]].forEach((n, k) => view.setFloat32(o + k * 4, n, true));
    view.setUint32(o + 32, at, true);
    view.setUint16(o + 36, bytes.length, true);
    view.setUint8(o + 38, r.h ?? 0);
    view.setUint8(o + 39, r.valign ?? 0);
    view.setUint32(o + 28, (r.layer ?? 0) | (7 << 24), true);
    view.setUint8(o + 44, r.face ?? (r.stroke ? STROKE_FACE : 0));
    view.setUint8(o + 45, r.stroke ? 1 : 0);
    parts.push(bytes);
    at += bytes.length;
  });
  const strings = new Uint8Array(at);
  let p = 0;
  for (const b of parts) {
    strings.set(b, p);
    p += b.length;
  }
  return { records, strings };
}

const find = async (runs: Run[], query: string, max = 0) => {
  const { records, strings } = build(runs);
  return findText(records, strings, query, max);
};

describe("text search in a drawing", () => {
  it("matches as the PDF find does: not by case, accents, spaces or punctuation", async () => {
    const runs = [{ text: "Hall A-12" }, { text: "ÉTAGE 2" }, { text: "ﬁnish" }, { text: "other" }];
    expect((await find(runs, "a12"))!.hits).toHaveLength(1);
    expect((await find(runs, "A 1-2"))!.hits).toHaveLength(1);
    expect((await find(runs, "etage"))!.hits).toHaveLength(1);
    expect((await find(runs, "ÉTAGE"))!.hits).toHaveLength(1);
    expect((await find(runs, "finish"))!.hits).toHaveLength(1);
    expect((await find(runs, "nothing"))!.hits).toHaveLength(0);
  });

  it("finds each place of a run, and none for a query with nothing to match", async () => {
    expect((await find([{ text: "ab ab ab" }], "AB"))!.hits).toHaveLength(3);
    // Not twice for overlapping places.
    expect((await find([{ text: "aaa" }], "aa"))!.hits).toHaveLength(1);
    expect((await find([{ text: "a.b" }], "..."))!.hits).toHaveLength(0);
    expect(folded("  Éé-9 ")).toBe("ee9");
    expect(folded("x".repeat(MAX_FIND_QUERY + 50))).toHaveLength(MAX_FIND_QUERY);
  });

  it("lists the hits down the drawing, then left to right", async () => {
    const runs = [
      { text: "n", x: 5, y: 10 },
      { text: "n", x: 1, y: 10 },
      { text: "n", x: 3, y: 50 },
    ];
    const found = (await find(runs, "n"))!;
    expect(found.hits.map((h) => [h.box[0] > 2 ? "right" : "left", h.box[1] > 40 ? "high" : "low"])).toEqual([
      ["right", "high"],
      ["left", "low"],
      ["right", "low"],
    ]);
  });

  it("stops at the most hits asked for and says so; 0 asks for all", async () => {
    const runs = Array.from({ length: 5 }, () => ({ text: "x" }));
    const some = (await find(runs, "x", 3))!;
    expect(some.hits).toHaveLength(3);
    expect(some.capped).toBe(true);
    const all = (await find(runs, "x", 5))!;
    expect(all.hits).toHaveLength(5);
    expect(all.capped).toBe(false);
    expect((await find(runs, "x", 0))!.hits).toHaveLength(5);
  });

  it("boxes the characters it found, placed by the run's frame and alignment", async () => {
    // "ABCD", cap height 2 along y of a frame turned a quarter: u = (0, 2), v = (-2, 0).
    const left = (await find([{ text: "ABCD", x: 10, y: 20, u: [2, 0], v: [0, 2] }], "bc"))!.hits[0]!.box;
    expect(left[0]).toBeCloseTo(10 + 1 * 0.8 * 2);
    expect(left[2]).toBeCloseTo(10 + 3 * 0.8 * 2);
    expect(left[1]).toBeCloseTo(20 - (434 / 1409) * 2);
    expect(left[3]).toBeCloseTo(20 + 2);
    // Centred: the run spans half its width each side of the anchor.
    const centred = (await find([{ text: "ABCD", x: 10, y: 20, u: [2, 0], v: [0, 2], h: 1 }], "bc"))!.hits[0]!.box;
    expect(centred[0]).toBeCloseTo(10 - 2 * 0.8 * 2 + 1 * 0.8 * 2);
    // Right: it ends at the anchor.
    const right = (await find([{ text: "ABCD", x: 10, y: 20, u: [2, 0], v: [0, 2], h: 2 }], "d"))!.hits[0]!.box;
    expect(right[2]).toBeCloseTo(10);
    // Turned a quarter: along y, up is minus x.
    const turned = (await find([{ text: "ABCD", x: 10, y: 20, u: [0, 2], v: [-2, 0] }], "bc"))!.hits[0]!.box;
    expect(turned[1]).toBeCloseTo(20 + 1 * 0.8 * 2);
    expect(turned[3]).toBeCloseTo(20 + 3 * 0.8 * 2);
    expect(turned[2]).toBeCloseTo(10 + (434 / 1409) * 2);
    expect(turned[0]).toBeCloseTo(10 - 2);
  });

  it("gives up, with nothing, when it is aborted", async () => {
    const runs = Array.from({ length: 20000 }, (_, i) => ({ text: `run ${i} text` }));
    const { records, strings } = build(runs);
    const controller = new AbortController();
    const search = findText(records, strings, "text", 0, { signal: controller.signal });
    controller.abort();
    expect(await search).toBeNull();
  });
});

describe("hit boxes by the advances of the face", () => {
  it("follow an outline face's advances, the face byte of the record naming them", async () => {
    // Face 4 is the serif: its M is wide and its I narrow, the sans (0) has others.
    const serif = new Map([[advanceKey(4, "I"), 0.5], [advanceKey(4, "M"), 1.5]]);
    const { records, strings } = build([{ text: "IMI", x: 0, y: 0, u: [1, 0], v: [0, 1], face: 4 }]);
    const box = (await findText(records, strings, "m", 0, { advances: serif }))!.hits[0]!.box;
    expect([box[0], box[2]]).toEqual([0.5, 2]);
    // The same text in the sans: its advances are not in the map, the average is used.
    const sans = build([{ text: "IMI", x: 0, y: 0, u: [1, 0], v: [0, 1], face: 0 }]);
    const other = (await findText(sans.records, sans.strings, "m", 0, { advances: serif }))!.hits[0]!.box;
    expect(other[2] - other[0]).toBeCloseTo(0.8);
    // Its descent is the family's: a mono face reaches lower than a sans one.
    const mono = build([{ text: "I", face: 8 }]);
    const m = (await findText(mono.records, mono.strings, "i", 0))!.hits[0]!.box;
    expect(m[1]).toBeCloseTo(-615 / 1349);
  });
});

describe("text in the stroke font", () => {
  // The stroke font's advances: an I narrow, an M wide.
  const advances = new Map([[advanceKey(STROKE_FACE, "I"), 0.4], [advanceKey(STROKE_FACE, "M"), 1.2], [advanceKey(STROKE_FACE, "A"), 1]]);

  it("is found as outline text is, and boxed by the font's own advances", async () => {
    const { records, strings } = build([{ text: "IMA", x: 10, y: 20, u: [2, 0], v: [0, 2], stroke: true }]);
    const found = (await findText(records, strings, "m", 0, { advances }))!;
    expect(found.hits).toHaveLength(1);
    // The M starts after the I (0.4) and ends 1.2 later, in cap heights of 2; the descent is a third.
    const box = found.hits[0]!.box;
    expect(box[0]).toBeCloseTo(10 + 0.4 * 2);
    expect(box[2]).toBeCloseTo(10 + 1.6 * 2);
    expect(box[1]).toBeCloseTo(20 - (1 / 3) * 2);
    // Centred, by the whole run's width (2.6).
    const centred = build([{ text: "IMA", x: 10, y: 20, u: [2, 0], v: [0, 2], stroke: true, h: 1 }]);
    const c = (await findText(centred.records, centred.strings, "m", 0, { advances }))!.hits[0]!.box;
    expect(c[0]).toBeCloseTo(10 + (-1.3 + 0.4) * 2);
  });

  it("is boxed by the advances of the shape font its record names", async () => {
    const { records, strings } = build([{ text: "MM", stroke: true, face: 254 }]);
    const box = (await findText(records, strings, "mm", 0, { advances: new Map([[advanceKey(254, "M"), 2]]) }))!.hits[0]!.box;
    expect(box[2] - box[0]).toBeCloseTo(4);
    expect(box[1]).toBeCloseTo(-1 / 3);
  });

  it("is boxed with the average advance until the font's are known", async () => {
    const { records, strings } = build([{ text: "IMA", stroke: true }]);
    const box = (await findText(records, strings, "ma", 0))!.hits[0]!.box;
    expect(box[2] - box[0]).toBeCloseTo(2 * 0.8);
  });

  it("gives its characters, once each in each face, for the advances to be asked", () => {
    const { records, strings } = build([
      { text: "IMI", stroke: true },
      { text: "outline", face: 5 },
      { text: "AM", stroke: true },
    ]);
    expect(facesAndChars(records, strings)).toEqual([
      { face: STROKE_FACE, text: "IMA" },
      { face: 5, text: "outline" },
    ]);
  });
});

describe("text on a layer that is not shown", () => {
  const runs = [
    { text: "door", layer: 0 },
    { text: "door", layer: 3, stroke: true },
    { text: "door", layer: 3 },
    { text: "door", layer: 70000 % 65536 },
  ];

  it("is not found, whichever font it is in, and does not count against the hits asked for", async () => {
    const { records, strings } = build(runs);
    expect((await findText(records, strings, "door", 0))!.hits).toHaveLength(4);
    const shown = (await findText(records, strings, "door", 0, { visible: (layer) => layer !== 3 }))!;
    expect(shown.hits).toHaveLength(2);
    // Two are hidden and one hit asked for: it is the first of the two shown, and there is another.
    const one = (await findText(records, strings, "door", 1, { visible: (layer) => layer !== 3 }))!;
    expect([one.hits.length, one.capped]).toEqual([1, true]);
    const none = (await findText(records, strings, "door", 0, { visible: () => false }))!;
    expect([none.hits.length, none.capped]).toEqual([0, false]);
  });
});

describe("where the view goes for a hit", () => {
  const view = { scale: 10, width: 1000, height: 800, minScale: 0.001 };

  it("centres on it and zooms in until it is readable", () => {
    // A box 20 by 4 units, wanted at a quarter of the width (250 px) and a tenth of the height (80 px).
    const at = aimAt([100, 200, 120, 204], view);
    expect(at.cx).toBe(110);
    expect(at.cy).toBe(202);
    expect(at.scale).toBeCloseTo(Math.max(20 / 250, 4 / 80));
  });

  it("does not zoom out for a view that is closer than that, and stops at the camera's limit", () => {
    expect(aimAt([0, 0, 20, 4], { ...view, scale: 0.01 }).scale).toBe(0.01);
    expect(aimAt([0, 0, 1e-9, 1e-9], view).scale).toBe(view.minScale);
  });
});
