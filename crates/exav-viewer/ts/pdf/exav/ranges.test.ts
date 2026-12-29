import { afterEach, describe, expect, it, vi } from "vitest";

import type { ByteRanges } from "../../core/types.js";
import { createFetches, joined, urlBytes, WHOLE_UNDER, type Piece } from "./ranges.js";

const spans = (...pairs: number[]) => Float64Array.from(pairs);

/** A file whose reads end when the test says. */
function held() {
  const reads: { from: number; signal: AbortSignal; end(): void; fail(why: string): void }[] = [];
  const source: ByteRanges = {
    size: 1 << 30,
    read: (offset, length, signal) =>
      new Promise((resolve, reject) => {
        reads.push({ from: offset, signal, end: () => resolve(new Uint8Array(length)), fail: (why) => reject(new Error(why)) });
      }),
  };
  const ready: number[] = [];
  const got: Piece[] = [];
  const failed: string[] = [];
  const fetches = createFetches(source, { got: (p) => got.push(p), ready: (id) => ready.push(id), failed: (e) => failed.push(e.message) });
  return { reads, ready, got, failed, fetches };
}

const settle = () => new Promise((resolve) => setTimeout(resolve));
const MB = 1 << 20;

describe("reading a file by parts", () => {
  it("reads ranges closer than 64 KB as one", () => {
    expect(joined(spans(0, 10, 100, 200, 65_736, 65_800))).toEqual([
      [0, 200],
      [65_736, 65_800],
    ]);
  });

  it("reads for a page on screen at once, whatever is being read for others", async () => {
    const f = held();
    for (const id of [1, 2, 3, 4]) f.fetches.need(id, spans(id * MB, id * MB + 10), 3);
    expect(f.reads.map((r) => r.from / MB)).toEqual([1, 2]);
    f.fetches.need(5, spans(5 * MB, 5 * MB + 10), 0);
    expect(f.reads.map((r) => r.from / MB)).toEqual([1, 2, 5]);
    f.reads[2]!.end();
    await settle();
    expect(f.ready).toEqual([5]);
  });

  it("starts a waiting read first when its page comes on screen", () => {
    const f = held();
    for (const id of [1, 2, 3, 4]) f.fetches.need(id, spans(id * MB, id * MB + 10), 3);
    f.fetches.setRank(4, 0);
    expect(f.reads.map((r) => r.from / MB)).toEqual([1, 2, 4]);
  });

  it("aborts a read once nothing waits for it, and reads what two wait for once", async () => {
    const f = held();
    f.fetches.need(1, spans(0, 100), 0);
    f.fetches.need(2, spans(10, 20), 0);
    expect(f.reads).toHaveLength(1);
    f.fetches.drop(1);
    expect(f.reads[0]!.signal.aborted).toBe(false);
    f.fetches.drop(2);
    expect(f.reads[0]!.signal.aborted).toBe(true);
    f.reads[0]!.fail("aborted");
    await settle();
    expect(f.failed).toEqual([]);
  });

  it("says a read that fails", async () => {
    const f = held();
    f.fetches.need(1, spans(0, 100), 0);
    f.reads[0]!.fail("HTTP 500");
    await settle();
    expect(f.failed).toEqual(["HTTP 500"]);
    expect(f.ready).toEqual([]);
  });
});

describe("a file at an address", () => {
  afterEach(() => vi.unstubAllGlobals());
  const signal = new AbortController().signal;

  it("is downloaded whole, once, from a server that ignores ranges", async () => {
    const fetch = vi.fn(async () => new Response(new Uint8Array(WHOLE_UNDER * 2)));
    vi.stubGlobal("fetch", fetch);
    const file = await urlBytes("http://files.test/a.pdf", signal);
    expect("data" in file && file.data.length).toBe(WHOLE_UNDER * 2);
    expect("ignored" in file && file.ignored).toBe(true);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("is read by ranges from one that answers them, and a refusal later is an error", async () => {
    const size = WHOLE_UNDER * 4;
    let fail = false;
    vi.stubGlobal("fetch", async (_url: string, init?: RequestInit) => {
      if (fail) return new Response(null, { status: 503 });
      const [from, to] = /bytes=(\d+)-(\d+)/.exec(new Headers(init?.headers).get("range")!)!.slice(1).map(Number);
      return new Response(new Uint8Array(to! - from! + 1), { status: 206, headers: { "content-range": `bytes ${from}-${to}/${size}` } });
    });
    const file = await urlBytes("http://files.test/a.pdf", signal);
    if (!("ranges" in file)) throw new Error("not by ranges");
    expect(file.ranges.size).toBe(size);
    expect(await file.ranges.read(100, 50, signal)).toHaveLength(50);
    fail = true;
    await expect(file.ranges.read(200, 50, signal)).rejects.toThrow("503");
  });
});
