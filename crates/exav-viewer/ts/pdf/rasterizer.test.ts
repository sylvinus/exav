import { afterEach, describe, expect, it, vi } from "vitest";

import type { LoadedPdf, PdfEngine } from "./engine.js";
import { createRasterizer } from "./rasterizer.js";

/** An engine whose documents open when the test says, named after their first byte. */
function engine() {
  const opening = new Map<number, { resolve(): void; reject(e: Error): void }>();
  const destroyed: number[] = [];
  const createEngine = () =>
    ({
      renderDpr: () => 1,
      open: (source: { data: Uint8Array }, signal?: AbortSignal) =>
        new Promise<LoadedPdf>((resolve, reject) => {
          const name = source.data[0]!;
          const doc = { numPages: 1, pageSize: async () => ({ width: 1, height: 1 }), renderPageToBlob: async () => new Blob([String(name)]), destroy: () => void destroyed.push(name) };
          opening.set(name, { resolve: () => resolve(doc as unknown as LoadedPdf), reject });
          signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        }),
    }) as unknown as PdfEngine;
  return { createEngine, opening, destroyed };
}

const bytes = (n: number) => new Uint8Array([n]).buffer;

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("the rasteriser", () => {
  it("closes the document another one takes the place of", async () => {
    const e = engine();
    const r = createRasterizer(e);
    const first = r.open("a", bytes(1));
    e.opening.get(1)!.resolve();
    expect(await first).toBe(true);
    const second = r.open("a", bytes(2));
    e.opening.get(2)!.resolve();
    expect(await second).toBe(true);
    expect(e.destroyed).toEqual([1]);
    expect(await (await r.draw("a", 1, 10))!.text()).toBe("2");
  });

  it("keeps the newer document of an id when the opening of the older one ends after it", async () => {
    const e = engine();
    const r = createRasterizer(e);
    const first = r.open("a", bytes(1));
    const second = r.open("a", bytes(2));
    e.opening.get(1)!.reject(new Error("broken"));
    e.opening.get(2)!.resolve();
    expect(await Promise.all([first, second])).toEqual([true, true]);
    expect(await r.draw("a", 1, 10)).not.toBeNull();
  });

  it("gives up an opening that is not answered in time, and stops it", async () => {
    vi.useFakeTimers();
    const e = engine();
    const signals: AbortSignal[] = [];
    const inner = e.createEngine();
    const r = createRasterizer({ createEngine: () => ({ ...inner, open: (s, signal) => (signals.push(signal!), inner.open(s, signal)) }) }, { timeoutMs: 1000 });
    const opened = r.open("a", bytes(1));
    await vi.advanceTimersByTimeAsync(1000);
    expect(await opened).toBe(false);
    expect(signals[0]!.aborted).toBe(true);
  });

  /** Opens `id` as the document `n`, or fails to. */
  const open = async (e: ReturnType<typeof engine>, r: ReturnType<typeof createRasterizer>, id: string, n: number, fails = false) => {
    const opened = r.open(id, bytes(n));
    if (fails) e.opening.get(n)!.reject(new Error("broken"));
    else e.opening.get(n)!.resolve();
    return opened;
  };

  it("closes the document used least recently, not the one opened first", async () => {
    const e = engine();
    const r = createRasterizer(e, { maxOpen: 2 });
    await open(e, r, "a", 1);
    await open(e, r, "b", 2);
    await r.draw("a", 1, 10);
    await open(e, r, "c", 3);
    expect(e.destroyed).toEqual([2]);
    await r.region("a", 1, 10, { x: 0, y: 0, width: 1, height: 1 }, "s");
    await open(e, r, "d", 4);
    expect(e.destroyed).toEqual([2, 3]);
  });

  it("gives no place to a document that did not open", async () => {
    const e = engine();
    const r = createRasterizer(e, { maxOpen: 2 });
    await open(e, r, "a", 1);
    expect(await open(e, r, "broken", 2, true)).toBe(false);
    await open(e, r, "b", 3);
    expect(e.destroyed).toEqual([]);
  });
});
