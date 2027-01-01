import { describe, expect, it, vi } from "vitest";

import { PdfEngineError } from "../engine.js";
import type { FromWorker, ToWorker } from "./protocol.js";
import { createSession, type NewJob } from "./session.js";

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
      postMessage(m: ToWorker) {
        w.got.push(m);
      },
      terminate() {
        w.ended = true;
      },
      say(data: FromWorker) {
        (w as unknown as Worker).onmessage!({ data } as MessageEvent);
      },
    } as unknown as Fake;
    all.push(w);
    return w;
  };
  return { all, start };
}

const job = (page: number): NewJob => ({ type: "draw", page, scale: 1, x: 0, y: 0, width: 1, height: 1, background: 0, rank: 0 });
const opened: FromWorker = { type: "opened", pages: 3, sizes: new Float64Array(6), warnings: [] };
const jobs = (w: Fake) => w.got.filter((m) => m.type === "draw").map((m) => (m as { page: number }).page);

/** A session whose first worker is loaded and has opened the document. */
async function open() {
  const w = workers();
  const session = createSession(w.start, new Uint8Array([1, 2, 3]));
  await vi.waitFor(() => expect(w.all).toHaveLength(1));
  w.all[0]!.say({ type: "loaded" });
  w.all[0]!.say(opened);
  await session.opened;
  return { ...w, session };
}

/** The next worker, opened. */
async function reopened(all: Fake[], n: number) {
  await vi.waitFor(() => expect(all[n]?.got[0]?.type).toBe("open"));
  all[n]!.say({ type: "loaded" });
  all[n]!.say(opened);
  return all[n]!;
}

describe("a document's worker", () => {
  it("is told how many bytes of pictures to keep, 0 included", async () => {
    const w = workers();
    const session = createSession(w.start, new Uint8Array([1]), undefined, undefined, undefined, undefined, true, 0);
    await vi.waitFor(() => expect(w.all[0]?.got[0]).toMatchObject({ type: "open", keepPictures: 0 }));
    session.destroy();
  });

  it("is ended, not asked, when the document is closed", async () => {
    const { all, session } = await open();
    const waiting = session.request(job(0)).done;
    session.destroy();
    await expect(waiting).rejects.toMatchObject({ name: "AbortError" });
    expect(all[0]!.ended).toBe(true);
    expect(all[0]!.got.map((m) => m.type)).toEqual(["open", "draw"]);
  });

  it("is replaced after a trap, asked again what was waiting, and a page that traps twice is given up", async () => {
    const { all, session } = await open();
    const bad = session.request(job(0));
    const other = session.request(job(1));
    all[0]!.say({ type: "trapped", id: bad.id, message: "unreachable" });
    expect(all[0]!.ended).toBe(true);
    const second = await reopened(all, 1);
    expect(jobs(second)).toEqual([0, 1]);
    second.say({ type: "trapped", id: bad.id, message: "unreachable" });
    await expect(bad.done).resolves.toEqual({ dead: true });
    const third = await reopened(all, 2);
    expect(jobs(third)).toEqual([1]);
    third.say({ type: "done", id: other.id });
    await expect(other.done).resolves.toMatchObject({ dead: false });
    // The page given up is not sent again.
    await expect(session.request(job(0)).done).resolves.toEqual({ dead: true });
    expect(jobs(third)).toEqual([1]);
    session.destroy();
  });

  it("of a file in parts is given what it asks for, and a new one gets the same without a read", async () => {
    const w = workers();
    const read = vi.fn(async (_offset: number, length: number) => new Uint8Array(length));
    const session = createSession(w.start, { size: 1000, read });
    await vi.waitFor(() => expect(w.all).toHaveLength(1));
    const first = w.all[0]!;
    expect(first.got.map((m) => m.type)).toEqual(["open-ranged", "ready"]);
    first.say({ type: "loaded" });
    first.say({ type: "need", id: null, ranges: Float64Array.of(900, 1000) });
    await vi.waitFor(() => expect(first.got.map((m) => m.type)).toEqual(["open-ranged", "ready", "feed", "ready"]));
    first.say(opened);
    await session.opened;
    const bad = session.request(job(0));
    first.say({ type: "trapped", id: bad.id, message: "unreachable" });
    await vi.waitFor(() => expect(w.all[1]?.got.map((m) => m.type)).toEqual(["open-ranged", "feed", "ready"]));
    expect(read).toHaveBeenCalledTimes(1);
    session.destroy();
    await expect(bad.done).rejects.toMatchObject({ name: "AbortError" });
  });

  it("of a file that cannot be read by parts is replaced by one given all of it", async () => {
    const w = workers();
    const onWhole = vi.fn();
    const session = createSession(w.start, { size: 10, read: async (_offset, length) => new Uint8Array(length) }, undefined, onWhole);
    await vi.waitFor(() => expect(w.all).toHaveLength(1));
    w.all[0]!.say({ type: "whole" });
    await vi.waitFor(() => expect(w.all[1]?.got.map((m) => m.type)).toEqual(["open"]));
    expect(w.all[0]!.ended).toBe(true);
    expect(onWhole).toHaveBeenCalled();
    w.all[1]!.say(opened);
    await expect(session.opened).resolves.toMatchObject({ pages: 3 });
    session.destroy();
  });

  it("of a file in parts fails the document when a read fails", async () => {
    const w = workers();
    let reads = 0;
    const onLost = vi.fn();
    const session = createSession(w.start, { size: 1000, read: async (_offset, length) => (++reads > 1 ? Promise.reject(new Error("HTTP 500")) : new Uint8Array(length)) }, onLost);
    await vi.waitFor(() => expect(w.all).toHaveLength(1));
    w.all[0]!.say({ type: "loaded" });
    w.all[0]!.say(opened);
    await session.opened;
    const page = session.request(job(0));
    const other = session.request(job(1));
    w.all[0]!.say({ type: "need", id: page.id, ranges: Float64Array.of(0, 10) });
    await vi.waitFor(() => expect(w.all[0]!.got.at(-1)).toEqual({ type: "ready", id: page.id }));
    w.all[0]!.say({ type: "need", id: other.id, ranges: Float64Array.of(500, 600) });
    await expect(other.done).rejects.toThrow("HTTP 500");
    await expect(page.done).rejects.toThrow("HTTP 500");
    expect(onLost).toHaveBeenCalledTimes(1);
    expect(w.all[0]!.ended).toBe(true);
  });

  it("asks for the password, again after a wrong one, and is not opened anew after a trap", async () => {
    const w = workers();
    const onLost = vi.fn();
    const ask = vi.fn(async (wrong: boolean) => (wrong ? "right" : "guess"));
    const session = createSession(w.start, new Uint8Array([1]), onLost, undefined, undefined, ask);
    await vi.waitFor(() => expect(w.all).toHaveLength(1));
    const first = w.all[0]!;
    first.say({ type: "loaded" });
    first.say({ type: "password", wrong: false });
    await vi.waitFor(() => expect(first.got.at(-1)).toEqual({ type: "password", password: "guess" }));
    first.say({ type: "password", wrong: true });
    await vi.waitFor(() => expect(first.got.at(-1)).toEqual({ type: "password", password: "right" }));
    first.say(opened);
    await session.opened;
    const page = session.request(job(0));
    first.say({ type: "trapped", id: page.id, message: "unreachable" });
    await expect(page.done).rejects.toThrow("needs its password again");
    expect(onLost).toHaveBeenCalledTimes(1);
    expect(w.all).toHaveLength(1);
  });

  it("that cannot load its module says the engine cannot run", async () => {
    const w = workers();
    const session = createSession(w.start, new Uint8Array([1]));
    await vi.waitFor(() => expect(w.all).toHaveLength(1));
    w.all[0]!.onerror!({ message: "no script" } as ErrorEvent);
    await expect(session.opened).rejects.toBeInstanceOf(PdfEngineError);
  });

  it("reads a text again while it names a file not given yet", async () => {
    const w = workers();
    const asked: string[] = [];
    const file = async (name: string) => (asked.push(name), new Uint8Array([1]));
    const fonts = { latin: new Uint8Array(0), hasPackage: false, index: async () => null, file };
    const session = createSession(w.start, new Uint8Array([1]), undefined, undefined, fonts);
    await vi.waitFor(() => expect(w.all).toHaveLength(1));
    const worker = w.all[0]!;
    worker.say({ type: "loaded" });
    worker.say(opened);
    const read = session.request({ type: "text", page: 0, rank: 1 });
    const passes = ["set-fonts", "open", "text", "add-font", "apply-fonts", "text"];
    worker.say({ type: "done", id: read.id, value: ["without"], files: ["FoxitSans.pfb"] });
    await vi.waitFor(() => expect(worker.got.map((m) => m.type)).toEqual(passes));
    // With the font there, its CMap is named too.
    worker.say({ type: "done", id: read.id, value: ["font"], files: ["cmaps.brotli"] });
    await vi.waitFor(() => expect(worker.got.map((m) => m.type)).toEqual([...passes, "add-font", "apply-fonts", "text"]));
    // Nothing new is named: the answer stands.
    worker.say({ type: "done", id: read.id, value: ["both"], files: ["cmaps.brotli"] });
    await expect(read.done).resolves.toMatchObject({ value: ["both"] });
    expect(asked).toEqual(["FoxitSans.pfb", "cmaps.brotli"]);
    session.destroy();
  });

  it("reads a text again that was read before a file given meanwhile", async () => {
    const w = workers();
    const fonts = { latin: new Uint8Array(0), hasPackage: false, index: async () => null, file: async () => new Uint8Array([1]) };
    const session = createSession(w.start, new Uint8Array([1]), undefined, undefined, fonts);
    await vi.waitFor(() => expect(w.all).toHaveLength(1));
    const worker = w.all[0]!;
    worker.say({ type: "loaded" });
    worker.say(opened);
    const read = session.request({ type: "text", page: 0, rank: 1 });
    // The drawing of the page asks for the file first.
    worker.say({ type: "fonts", page: 0, wanted: ["FoxitSans.pfb"], lacking: false, glyphs: new Uint32Array() });
    await vi.waitFor(() => expect(worker.got.at(-1)?.type).toBe("apply-fonts"));
    worker.say({ type: "done", id: read.id, value: ["without"], files: ["FoxitSans.pfb"] });
    await vi.waitFor(() => expect(worker.got.at(-1)?.type).toBe("text"));
    // It had the file this time.
    worker.say({ type: "done", id: read.id, value: ["with"], files: ["FoxitSans.pfb"] });
    await expect(read.done).resolves.toMatchObject({ value: ["with"] });
    session.destroy();
  });
});
