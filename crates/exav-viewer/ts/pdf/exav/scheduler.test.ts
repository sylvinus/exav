import { describe, expect, it } from "vitest";

import type { DrawJob, FromWorker, Rank } from "./protocol.js";
import { createScheduler, type PdfModule } from "./scheduler.js";

/** A module that records what it is asked, and a scheduler stepped by hand. */
function setup(over: Partial<PdfModule> = {}) {
  const calls: string[] = [];
  const sent: FromWorker[] = [];
  let steps: (() => void)[] = [];
  const module: PdfModule = {
    needs: () => new Float64Array(),
    missing: () => new Float64Array(),
    begin: (page) => (calls.push(`begin ${page}`), true),
    resume: () => true,
    cancel: () => void calls.push("cancel"),
    wanted: () => "",
    lacking: () => false,
    missingGlyphs: () => new Uint32Array(),
    applyFonts: () => void calls.push("apply"),
    tile: (page, _scale, x, y, width, height) => (calls.push(`tile ${page} ${x},${y} ${width}x${height}`), { gaps: "", takeRgba: () => new Uint8ClampedArray(4), free: () => {} }),
    text: () => ({ text: "", gaps: "", takeStarts: () => new Uint32Array(1), takeRuns: () => new Float64Array(), takeEdges: () => new Float32Array(), takeOrder: () => new Uint32Array(), free: () => {} }),
    links: () => '{"links":[]}',
    notes: () => '{"notes":[]}',
    attachments: () => '{"files":[]}',
    attachment: () => new Uint8Array(),
    destination: () => undefined,
    outline: () => '{"entries":[]}',
    labels: () => '{"labels":null}',
    layers: () => '{"layers":[],"order":[],"radioGroups":[]}',
    setLayers: () => {},
    structure: () => '{"elements":null,"content":[]}',
    find: () => '{"matches":[]}',
    ...over,
  };
  const scheduler = createScheduler(module, {
    post: (m) => void sent.push(m),
    defer: (step) => void steps.push(step),
  });
  /** One step, and what it left to do after its awaits. */
  const step = async () => {
    const [next, ...rest] = steps;
    steps = rest;
    next?.();
    for (let i = 0; i < 5; i++) await Promise.resolve();
  };
  const run = async () => {
    for (let i = 0; i < 100 && steps.length; i++) await step();
  };
  return { scheduler, calls, sent, step, run };
}

const draw = (id: number, page: number, rank: Rank, width = 100, height = 100): DrawJob => ({ type: "draw", id, page, scale: 1, x: 0, y: 0, width, height, background: 0, rank });
const done = (sent: FromWorker[]) => sent.filter((m) => m.type === "done").map((m) => (m as { id: number }).id);

describe("the worker's queue", () => {
  it("lists the files of a document and reads one", async () => {
    const t = setup({
      attachments: (page, max) => JSON.stringify({ files: [{ id: "7.0", name: `${page} ${max}` }] }),
      attachment: (id, max) => new TextEncoder().encode(`${id} ${max}`),
    });
    t.scheduler.add({ type: "files", id: 1, page: -2, maxFiles: 5, rank: 1 });
    t.scheduler.add({ type: "file", id: 2, page: -1, file: "7.0", maxBytes: 9, rank: 1 });
    await t.run();
    const values = t.sent.flatMap((m) => (m.type === "done" ? [m.value] : []));
    expect(values).toEqual([{ files: [{ id: "7.0", name: "-2 5" }] }, new TextEncoder().encode("7.0 9")]);
  });

  it("draws a tile of 1,024 px at a time, the last of a row and column cut", async () => {
    const t = setup();
    t.scheduler.add(draw(1, 0, 0, 1500, 1100));
    await t.run();
    expect(t.calls).toEqual(["begin 0", "tile 0 0,0 1024x1024", "tile 0 1024,0 476x1024", "tile 0 0,1024 1024x76", "tile 0 1024,1024 476x76"]);
    expect(done(t.sent)).toEqual([1]);
  });

  it("says what a page lacks before its tiles, and records it again after fonts are applied", async () => {
    const t = setup({ wanted: () => "a.woff2", lacking: () => true });
    t.scheduler.add(draw(1, 0, 0));
    await t.run();
    expect(t.sent.map((m) => m.type)).toEqual(["fonts", "tile", "done"]);
    expect(t.sent[0]).toEqual({ type: "fonts", page: 0, wanted: ["a.woff2"], lacking: true, glyphs: new Uint32Array() });
    expect(t.sent[1]).toMatchObject({ fonts: true });
    t.scheduler.applyFonts();
    t.scheduler.add(draw(2, 0, 0));
    await t.run();
    expect(t.calls).toEqual(["begin 0", "tile 0 0,0 100x100", "apply", "begin 0", "tile 0 0,0 100x100"]);
  });

  it("counts an outline's entries itself, the module's limit counting more than entries", async () => {
    const asked: number[] = [];
    const t = setup({
      outline: (_depth, entries) => (asked.push(entries), JSON.stringify({ entries: [1, 2, 3].map((n) => ({ level: 0, title: `${n}`, dest: "d0" })), gaps: "cut" })),
      destination: () => '{"page":0,"fit":"Fit"}',
    });
    t.scheduler.add({ type: "outline", id: 1, page: -1, rank: 1, maxDepth: 3, maxEntries: 2 });
    await t.run();
    expect(asked).toEqual([Infinity]);
    expect(t.sent[0]).toMatchObject({ value: { entries: [{ title: "1" }, { title: "2" }], gaps: "cut" } });
    expect((t.sent[0] as { value: { entries: unknown[] } }).value.entries).toHaveLength(2);
  });

  it("keeps the links that lead somewhere: an address, a place or a named action", async () => {
    const links = [{ url: "https://example.org/" }, { named: "NextPage" }, { dest: "d0" }, {}].map((l) => ({ areas: [[0, 0, 1, 1]], ...l }));
    const t = setup({ links: () => JSON.stringify({ links }), destination: () => '{"page":1,"fit":"Fit"}' });
    t.scheduler.add({ type: "links", id: 1, page: 0, rank: 1 });
    await t.run();
    const areas = [[0, 0, 1, 1]];
    expect((t.sent[0] as { value: unknown[] }).value).toEqual([
      { areas, url: "https://example.org/" },
      { areas, named: "NextPage" },
      { areas, to: { page: 1, y: null } },
    ]);
  });

  it("takes the most wanted first, as it is now", async () => {
    const t = setup();
    t.scheduler.add(draw(1, 0, 2));
    t.scheduler.add(draw(2, 1, 3));
    t.scheduler.add(draw(3, 2, 2));
    t.scheduler.setRank(2, 0);
    await t.run();
    expect(done(t.sent)).toEqual([2, 1, 3]);
  });

  it("hears a cancel between two tiles, and draws no more of it", async () => {
    const t = setup();
    t.scheduler.add(draw(1, 0, 0, 4096, 1024));
    await t.step(); // begin
    await t.step(); // first tile
    t.scheduler.cancel(1);
    await t.run();
    expect(t.calls.filter((c) => c.startsWith("tile"))).toHaveLength(1);
    expect(done(t.sent)).toEqual([]);
  });

  it("records a page in slices, and lets one half recorded go when nothing waits for it", async () => {
    const t = setup({ begin: () => false, resume: () => false });
    t.scheduler.add(draw(1, 0, 0));
    await t.step();
    await t.step();
    t.scheduler.cancel(1);
    await t.run();
    expect(t.calls).toEqual(["cancel"]);
  });

  it("sets aside a page that is missing parts, and takes it up when they are there", async () => {
    let missing = Float64Array.of(10, 20);
    const t = setup({ needs: (page) => (page === 0 ? missing.slice() : new Float64Array()) });
    t.scheduler.add(draw(1, 0, 0));
    t.scheduler.add(draw(2, 1, 3));
    await t.run();
    expect(t.sent[0]).toEqual({ type: "need", id: 1, ranges: Float64Array.of(10, 20) });
    expect(done(t.sent)).toEqual([2]);
    missing = new Float64Array();
    t.scheduler.ready(1);
    await t.run();
    expect(done(t.sent)).toEqual([2, 1]);
  });

  it("says a trap and does nothing after it", async () => {
    const t = setup({
      tile: () => {
        throw new WebAssembly.RuntimeError("unreachable");
      },
    });
    t.scheduler.add(draw(1, 0, 0));
    t.scheduler.add(draw(2, 1, 0));
    await t.run();
    expect(t.sent).toEqual([{ type: "trapped", id: 1, message: "unreachable" }]);
    expect(t.calls).toEqual(["begin 0"]);
  });
});
