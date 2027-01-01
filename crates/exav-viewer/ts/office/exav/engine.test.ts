import { afterEach, describe, expect, it, vi } from "vitest";

import type { FromWorker, ToWorker } from "../../pdf/exav/protocol.js";
import { createOfficeEngine, EARLY_PAGES } from "./engine.js";

vi.mock("./fonts.js", () => ({
  fallbackFaces: async () => Array.from({ length: 5 }, () => new ArrayBuffer(1)),
  officeFonts: async (_store: unknown, needs: string) => [{ family: needs, bold: false, italic: false, data: new ArrayBuffer(1) }],
}));

interface Fake extends Worker {
  got: ToWorker[];
  ended: boolean;
  say(message: FromWorker): void;
}

/** Workers that answer only what the test says. */
function workers() {
  const all: Fake[] = [];
  const start = () => {
    const w = {
      got: [] as ToWorker[],
      ended: false,
      postMessage: (m: ToWorker) => void w.got.push(m),
      terminate: () => void (w.ended = true),
      say: (data: FromWorker) => (w as unknown as Worker).onmessage!({ data } as MessageEvent),
    } as unknown as Fake;
    all.push(w);
    return w;
  };
  return { all, start };
}

const got = (w: Fake, type: ToWorker["type"]) => w.got.find((m) => m.type === type);
const asked = async (all: Fake[], n: number, type: ToWorker["type"]) => {
  await vi.waitFor(() => expect(all[n] && got(all[n]!, type)).toBeTruthy());
  return all[n]!;
};
const opened = (pages: number, more: object = {}) => ({ type: "opened", pages, sizes: new Float64Array(pages * 2).fill(10), warnings: [], complete: true, ...more }) as FromWorker;
const FILE = new Uint8Array([80, 75, 3, 4]);

afterEach(() => vi.useRealTimers());

describe("an Office document's engine", () => {
  it("gives the worker the file, the limits and the fonts it asks for, and leaves the host its bytes", async () => {
    const { all, start } = workers();
    const data = FILE.slice();
    const opening = createOfficeEngine(start, { maxPages: 7 }, false, start).open({ data });
    const w = await asked(all, 0, "open");
    const open = got(w, "open") as Extract<ToWorker, { type: "open" }>;
    expect(new Uint8Array(open.data)).toEqual(FILE);
    expect(open.data).not.toBe(data.buffer);
    expect(open.office!.limits[3]).toBe(7);
    expect(open.office!.early).toBeUndefined();
    w.say({ type: "loaded" });
    w.say({ type: "wants", needs: "Carlito" });
    await asked(all, 0, "office-fonts");
    expect(got(w, "office-fonts")).toMatchObject({ fonts: [{ family: "Carlito" }] });
    w.say(opened(2));
    const doc = await opening;
    expect(doc.numPages).toBe(2);
    expect(doc.more).toBeUndefined();
    expect(all).toHaveLength(1);
    doc.destroy();
    expect(w.ended).toBe(true);
  });

  it("says what the whole file, a page and the outline leave out", async () => {
    const { all, start } = workers();
    const opening = createOfficeEngine(start, {}, false, start).open({ data: FILE });
    const w = await asked(all, 0, "open");
    w.say({ type: "loaded" });
    w.say({ type: "wants", needs: "" });
    await asked(all, 0, "office-fonts");
    w.say(opened(2, { warnings: ["the memory limit was reached: the rest is left out"] }));
    const doc = await opening;
    expect(doc.warnings!.get()).toEqual([{ key: "pdf_content_missing", count: 1 }]);
    const outline = doc.outline();
    await asked(all, 0, "outline");
    const { id } = got(w, "outline") as { id: number };
    w.say({ type: "done", id, value: { entries: [{ title: "One", level: 1, to: { page: 0, y: 0 } }], gaps: "a picture did not decode" } });
    expect(await outline).toMatchObject([{ title: "One" }]);
    expect(doc.warnings!.get()).toContainEqual({ key: "pdf_picture_unreadable", count: 1 });
    doc.destroy();
  });

  it("gives the comments of a document that says it has some, each page read once", async () => {
    const { all, start } = workers();
    const open = async (more: object) => {
      const n = all.length;
      const opening = createOfficeEngine(start, { maxComments: 5, maxCommentBytes: 6 }, false, start).open({ data: FILE });
      const w = await asked(all, n, "open");
      w.say({ type: "loaded" });
      w.say({ type: "wants", needs: "" });
      await asked(all, n, "office-fonts");
      w.say(opened(2, more));
      return { w, doc: await opening };
    };
    const without = await open({});
    expect(without.doc).not.toHaveProperty("comments");
    expect(without.doc.commentsKnown).toBeUndefined();
    without.doc.destroy();

    const { w, doc } = await open({ comments: "cut" });
    expect((got(w, "open") as Extract<ToWorker, { type: "open" }>).office!.limits.slice(6)).toEqual([5, 6]);
    expect(doc.commentsKnown).toBe("cut");
    const comments = doc.comments!(2);
    await vi.waitFor(() => expect(got(w, "comments")).toMatchObject({ page: 1 }));
    w.say({ type: "done", id: (got(w, "comments") as { id: number }).id, value: [{ author: "A", date: "", text: "t", area: [1, 1, 5, 5], replies: [] }] } as unknown as FromWorker);
    expect(await comments).toMatchObject([{ id: "2.0", page: 2, type: "Comment", area: { x: 0.1, y: 0.1 } }]);
    await doc.comments!(2);
    expect(w.got.filter((m) => m.type === "comments")).toHaveLength(1);
    doc.destroy();
  });

  it("shows the first pages of a long document, then all of them from a second worker", async () => {
    const { all, start } = workers();
    const opening = createOfficeEngine(start, {}, true, start).open({ data: FILE });
    const first = await asked(all, 0, "open");
    expect((got(first, "open") as { office: { early?: number } }).office.early).toBe(EARLY_PAGES);
    first.say({ type: "loaded" });
    first.say({ type: "wants", needs: "" });
    await asked(all, 0, "office-fonts");
    first.say(opened(3, { complete: false, early: "exact" }));
    const doc = await opening;
    expect(doc.numPages).toBe(3);
    expect(doc.more!.get()).toBeNull();
    const second = await asked(all, 1, "open");
    expect((got(second, "open") as { office: { early?: number } }).office.early).toBeUndefined();
    second.say({ type: "loaded" });
    second.say({ type: "wants", needs: "" });
    await asked(all, 1, "office-fonts");
    second.say(opened(40));
    await vi.waitFor(() => expect(doc.more!.get()).toMatchObject({ numPages: 40 }));
    // Taken: whoever has it ends it.
    doc.destroy();
    expect([first.ended, second.ended]).toEqual([true, false]);
  });

  it("stops the second worker when the document is closed before it is done", async () => {
    const { all, start } = workers();
    const opening = createOfficeEngine(start, {}, true, start).open({ data: FILE });
    const first = await asked(all, 0, "open");
    first.say({ type: "loaded" });
    first.say({ type: "wants", needs: "" });
    await asked(all, 0, "office-fonts");
    first.say(opened(3, { complete: false, early: "near" }));
    const doc = await opening;
    const second = await asked(all, 1, "open");
    doc.destroy();
    expect(second.ended).toBe(true);
    expect(doc.more!.get()).toBeNull();
  });

  it("asks for the password once for both workers", async () => {
    const { all, start } = workers();
    const password = vi.fn(async () => "secret");
    const opening = createOfficeEngine(start, {}, true, start).open({ data: FILE }, undefined, password);
    const first = await asked(all, 0, "open");
    first.say({ type: "loaded" });
    first.say({ type: "password", wrong: false });
    await asked(all, 0, "password");
    first.say({ type: "wants", needs: "" });
    await asked(all, 0, "office-fonts");
    first.say(opened(3, { complete: false, early: "exact" }));
    const doc = await opening;
    const second = await asked(all, 1, "open");
    second.say({ type: "loaded" });
    second.say({ type: "password", wrong: false });
    await asked(all, 1, "password");
    expect(got(second, "password")).toMatchObject({ password: "secret" });
    expect(password).toHaveBeenCalledTimes(1);
    doc.destroy();
  });

  it("says once that an open document is lost, and not when it is closed", async () => {
    const { all, start } = workers();
    const onLost = vi.fn();
    const open = async () => {
      const n = all.length;
      const opening = createOfficeEngine(start, { timeoutMs: 1000 }, false, start, onLost).open({ data: FILE });
      const w = await asked(all, n, "open");
      w.say({ type: "loaded" });
      w.say({ type: "wants", needs: "" });
      await asked(all, n, "office-fonts");
      w.say(opened(2));
      return opening;
    };
    (await open()).destroy();
    expect(onLost).not.toHaveBeenCalled();
    const doc = await open();
    await doc.links(1).catch(() => {});
    await doc.links(2).catch(() => {});
    expect(onLost.mock.calls).toEqual([[new Error("no answer within 1000 ms")]]);
  });

  it("ends a worker that does not answer in time, but not while a password is waited for", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const { all, start } = workers();
    let give!: (password: string) => void;
    const opening = createOfficeEngine(start, { timeoutMs: 1000 }, false, start).open({ data: FILE }, undefined, () => new Promise((resolve) => (give = resolve)));
    const failed = expect(opening).rejects.toThrow("no answer within 1000 ms");
    const settle = () => vi.advanceTimersByTimeAsync(0);
    await settle();
    await settle();
    const w = all[0]!;
    w.say({ type: "loaded" });
    w.say({ type: "password", wrong: false });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(w.ended).toBe(false);
    give("x");
    await settle();
    expect(got(w, "password")).toBeTruthy();
    await vi.advanceTimersByTimeAsync(1001);
    expect(w.ended).toBe(true);
    await failed;
  });
});
