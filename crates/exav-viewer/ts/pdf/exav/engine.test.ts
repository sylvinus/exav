import { describe, expect, it, vi } from "vitest";

import { createPdfRasterizer } from "../index.js";
import { createRasterizer } from "../rasterizer.js";
import { renderer } from "../renderer.js";
import { createPdfEngine } from "./open.js";
import type { FromWorker, ToWorker } from "./protocol.js";

/** A worker that opens a document of two pages of 200 x 100 points and answers each job with `answer`. */
function fake(answer: (job: ToWorker) => FromWorker[]) {
  return () => {
    const w = {
      onmessage: null as null | ((e: { data: FromWorker }) => void),
      terminate() {},
      postMessage(m: ToWorker) {
        const say = (data: FromWorker) => queueMicrotask(() => w.onmessage!({ data }));
        if (m.type === "open") {
          say({ type: "loaded" });
          say({ type: "opened", pages: 2, sizes: new Float64Array([200, 100, 200, 100]), warnings: [] });
        } else answer(m).forEach(say);
      },
    };
    return w as unknown as Worker;
  };
}

const open = (answer: (job: ToWorker) => FromWorker[]) => createPdfEngine({ createWorker: fake(answer) }).open({ data: new Uint8Array(1) });

describe("exav's engine", () => {
  it("tells its worker to draw no icons of sticky notes when comments are turned off", async () => {
    for (const [comments, told] of [[undefined, undefined], [false, false]] as const) {
      const sent: ToWorker[] = [];
      const start = fake(() => []);
      const doc = await createPdfEngine({
        ...(comments !== undefined && { comments }),
        createWorker: () => {
          const w = start();
          const post = w.postMessage.bind(w);
          w.postMessage = (m: ToWorker) => (sent.push(m), post(m));
          return w;
        },
      }).open({ data: new Uint8Array(1) });
      const opening = sent.filter((m) => m.type === "open");
      expect(opening).toHaveLength(1);
      expect((opening[0] as { comments?: false }).comments).toBe(told);
      doc.destroy();
    }
  });

  it("puts a page's comments in fractions of the page, asked of the worker once", async () => {
    let asked = 0;
    const doc = await open((job) => (job.type === "comments" ? (asked++, [{ type: "done", id: job.id, value: [{ type: "Text", area: [20, 10, 20, 10], contents: "hello" }] }]) : []));
    const [comment] = await doc.comments!(1);
    expect(comment).toMatchObject({ id: "1.0", page: 1, text: "hello", area: { x: 0.1, y: 0.1 } });
    await doc.comments!(1);
    expect(asked).toBe(1);
    doc.destroy();
  });

  it("makes links of http(s) addresses and places in the document alone, in fractions of the page", async () => {
    const doc = await open((job) =>
      job.type === "links"
        ? [
            {
              type: "done",
              id: job.id,
              value: [
                { areas: [[20, 10, 100, 20]], url: "javascript:alert(1)" },
                { areas: [[20, 10, 100, 20]], url: "https://example.org/a" },
                { areas: [[0, 0, 200, 100]], to: { page: 1, y: 25 } },
                { areas: [[0, 0, 200, 100]], to: { page: 7, y: 0 } },
                { areas: [[0, 0, 200, 100]], url: "mailto:someone@example.org" },
                { areas: [[0, 0, 200, 100]], named: "LastPage" },
                { areas: [[0, 0, 200, 100]], named: "Print" },
              ],
            },
          ]
        : [],
    );
    const links = await doc.links(1);
    expect(links).toHaveLength(4);
    expect(links.slice(2)).toMatchObject([{ url: "mailto:someone@example.org" }, { action: "last" }]);
    expect(links[0]).toEqual({ url: "https://example.org/a", areas: [{ x: 0.1, y: 0.1, width: expect.closeTo(0.5), height: expect.closeTo(0.2) }] });
    const dest = (links[1] as { dest: string }).dest;
    expect(await doc.destination(dest)).toEqual({ pageNumber: 2, offset: 0.25 });
    // Not one of this document's.
    const other = await open(() => []);
    expect(await other.destination(dest)).toBeNull();
    doc.destroy();
    expect(await doc.destination(dest)).toBeNull();
  });

  it("names the pages that are lost", async () => {
    const doc = await open((job) =>
      job.type === "draw"
        ? [
            { type: "tile", id: job.id, x: 0, y: 0, width: 1, height: 1, image: new ArrayBuffer(4), gaps: "the page is lost: the file is damaged", fonts: false },
            { type: "done", id: job.id },
          ]
        : [],
    );
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    for (const page of [2, 1, 2]) await doc.renderPageTo(document.createElement("canvas"), page, 100);
    expect(doc.warnings!.get()).toEqual([{ key: "pdf_page_lost", count: 2, names: ["1", "2"] }]);
    vi.restoreAllMocks();
    doc.destroy();
  });

  it("says what a page leaves out, counting pages", async () => {
    const doc = await open((job) =>
      job.type === "draw"
        ? [
            { type: "tile", id: job.id, x: 0, y: 0, width: 1, height: 1, image: new ArrayBuffer(4), gaps: "a picture is over the pixel limit\nsomething new", fonts: false },
            { type: "done", id: job.id },
          ]
        : [],
    );
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    for (const page of [1, 2, 1]) await doc.renderPageTo(document.createElement("canvas"), page, 100);
    expect(doc.warnings!.get()).toEqual([
      { key: "pdf_picture_too_large", count: 2 },
      { key: "pdf_content_missing", count: 2 },
    ]);
    vi.restoreAllMocks();
    doc.destroy();
  });

  it("puts the pixels of a page drawn on white as they are, on a canvas kept in memory", async () => {
    const doc = await open((job) =>
      job.type === "draw"
        ? [
            { type: "tile", id: job.id, x: 3, y: 4, width: 1, height: 1, image: new Uint8Array([1, 2, 3, 255]).buffer, gaps: "", fonts: false },
            { type: "done", id: job.id },
          ]
        : [],
    );
    vi.stubGlobal(
      "ImageData",
      class {
        constructor(public data: Uint8ClampedArray) {}
      },
    );
    const ctx = { fillRect: vi.fn(), putImageData: vi.fn(), drawImage: vi.fn() };
    const getContext = vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(ctx as unknown as CanvasRenderingContext2D);
    await doc.renderPageTo(document.createElement("canvas"), 1, 100);
    expect(getContext.mock.calls).toEqual([["2d", { willReadFrequently: true }]]);
    expect(ctx.putImageData.mock.calls).toEqual([[{ data: new Uint8ClampedArray([1, 2, 3, 255]) }, 3, 4]]);
    expect(ctx.drawImage).not.toHaveBeenCalled();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    doc.destroy();
  });

  it("tells its worker of a page that no canvas shows any more", async () => {
    const forgot: number[] = [];
    const doc = await open((job) => {
      if (job.type === "forget") forgot.push(job.page);
      return job.type === "draw" ? [{ type: "done", id: job.id }] : [];
    });
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    const [a, b] = [document.createElement("canvas"), document.createElement("canvas")];
    await doc.renderPageTo(a, 2, 100);
    await doc.renderPageTo(b, 2, 100);
    doc.cancelRender(a);
    expect(forgot).toEqual([]);
    doc.cancelRender(b);
    expect(forgot).toEqual([1]);
    vi.restoreAllMocks();
    doc.destroy();
  });

  it("starts its worker while the file is read, and hears what it said meanwhile", async () => {
    let started = 0;
    const createWorker = () => {
      started++;
      const w = { onmessage: null as null | ((e: MessageEvent) => void), terminate() {}, postMessage() {} };
      queueMicrotask(() => w.onmessage?.({ type: "message", data: { type: "unavailable", message: "no module" } } as MessageEvent));
      return w as unknown as Worker;
    };
    let release!: (data: Uint8Array) => void;
    const ranges = { size: 4, read: () => new Promise<Uint8Array>((resolve) => (release = resolve)) };
    const opening = createPdfEngine({ createWorker }).open({ ranges });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(started).toBe(1);
    release(new Uint8Array(4));
    await expect(opening).rejects.toMatchObject({ code: "pdf_engine", message: "no module" });
    expect(started).toBe(1);
  });

  it("says the engine cannot run when the browser refuses to start a worker", async () => {
    const createWorker = (): Worker => {
      throw new DOMException("refused", "SecurityError");
    };
    await expect(createPdfEngine({ createWorker }).open({ data: new Uint8Array(1) })).rejects.toMatchObject({ code: "pdf_engine" });
  });

  it("says a file that could not be read in parts, not that the server sends none", async () => {
    let started = 0;
    const createWorker = () => {
      const first = !started++;
      const w = {
        onmessage: null as null | ((e: { data: FromWorker }) => void),
        terminate() {},
        postMessage(m: ToWorker) {
          const say = (data: FromWorker) => queueMicrotask(() => w.onmessage!({ data }));
          if (first && m.type === "open-ranged") say({ type: "whole" });
          if (!first && m.type === "open") {
            say({ type: "loaded" });
            say({ type: "opened", pages: 1, sizes: new Float64Array([1, 1]), warnings: [] });
          }
        },
      };
      return w as unknown as Worker;
    };
    const ranges = { size: 1 << 20, read: async (_offset: number, length: number) => new Uint8Array(length) };
    const doc = await createPdfEngine({ createWorker }).open({ ranges });
    expect(doc.warnings!.get()).toEqual([{ key: "source_not_in_parts", count: 1 }]);
    doc.destroy();
  });

  it("closes the document of a rasteriser call that is not answered in time", async () => {
    let ended = 0;
    const createWorker = fake(() => []);
    const engine = createPdfEngine({
      createWorker: () => {
        const w = createWorker();
        w.terminate = () => void ended++;
        return w;
      },
    });
    const rasterizer = createRasterizer({ createEngine: () => engine }, { timeoutMs: 10 });
    await rasterizer.open("a", new ArrayBuffer(1));
    expect(await rasterizer.draw("a", 1, 100)).toBeNull();
    expect(ended).toBe(1);
  });

  it("gives a rasteriser's region once the fonts of its page have come", async () => {
    const drawn: ToWorker[] = [];
    let applied = false;
    const answer = (m: ToWorker): FromWorker[] => {
      if (m.type === "apply-fonts") applied = true;
      if (m.type !== "draw") return [];
      drawn.push(m);
      const tile: FromWorker = { type: "tile", id: m.id, x: 0, y: 0, width: 1, height: 1, image: new Uint8Array([applied ? 2 : 1, 0, 0, 255]).buffer, gaps: "", fonts: !applied };
      const lacking: FromWorker = { type: "fonts", page: 0, wanted: ["FoxitSans.pfb"], lacking: false, glyphs: new Uint32Array() };
      return [...(applied ? [] : [lacking]), tile, { type: "done", id: m.id }];
    };
    vi.stubGlobal("fetch", async () => new Response(new Uint8Array(1)));
    vi.stubGlobal(
      "ImageData",
      class {
        constructor(public data: Uint8ClampedArray) {}
      },
    );
    const put: number[] = [];
    const ctx = { fillRect() {}, putImageData: (p: { data: Uint8ClampedArray }) => put.push(p.data[0]!) };
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(ctx as unknown as CanvasRenderingContext2D);
    // What the canvas holds when the picture is taken of it.
    vi.stubGlobal("createImageBitmap", async () => ({ holds: put.at(-1) }));
    const rasterizer = createRasterizer({ createEngine: () => createPdfEngine({ createWorker: fake(answer) }) });
    await rasterizer.open("a", new ArrayBuffer(1));
    expect(await rasterizer.region("a", 1, 400, { x: 0.5, y: 0, width: 0.25, height: 0.5 }, "s")).toEqual({ holds: 2 });
    expect(drawn.at(-1)).toMatchObject({ scale: 2, x: 200, y: 0, width: 100, height: 100 });
    rasterizer.destroy();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("is shown by the plugin as an error, not replaced, when it cannot run", async () => {
    vi.stubGlobal("Worker", class {});
    vi.stubGlobal("WebAssembly", undefined);
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const statuses: unknown[] = [];
    const view = await renderer.mount(document.createElement("div"), {
      options: {},
      file: { name: "a.pdf" },
      source: { bytes: async () => new Uint8Array(1) },
      signal: new AbortController().signal,
      status: (s: unknown) => statuses.push(s),
    } as never);
    expect(statuses.at(-1)).toMatchObject({ phase: "error", error: { code: "pdf_engine" } });
    view.destroy();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("says it cannot run without WebAssembly, in the rasteriser too", async () => {
    vi.stubGlobal("Worker", class {});
    vi.stubGlobal("WebAssembly", undefined);
    await expect(createPdfEngine().open({ data: new Uint8Array(1) })).rejects.toMatchObject({ code: "pdf_engine", message: expect.stringContaining("WebAssembly") });
    await expect(createPdfRasterizer().open("a", new ArrayBuffer(1))).rejects.toMatchObject({ code: "pdf_engine" });
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });
});
