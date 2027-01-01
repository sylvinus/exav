import { readdirSync, readFileSync } from "node:fs";

import { describe, expect, it, vi } from "vitest";

import { createPdfEngine } from "./open.js";
import { createFontStore, packagedUrls } from "./fonts.js";
import type { FromWorker, ToWorker } from "./protocol.js";

const answer = (body: string, status = 200) => new Response(body, { status });

/** A server of these paths, counting what is asked. */
function server(files: Record<string, string>) {
  const asked: string[] = [];
  const fetcher = vi.fn(async (input: RequestInfo | URL) => {
    const name = String(input).split("/").at(-1)!;
    asked.push(name);
    return files[name] === undefined ? answer("", 404) : answer(files[name]!);
  }) as typeof fetch;
  return { asked, fetcher };
}

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const hashOf = async (value: string) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))), (b) => b.toString(16).padStart(2, "0")).join("");

describe("the font store", () => {
  it("lists the Latin files, and takes the package's listed files with a plain name alone", async () => {
    const { fetcher } = server({ "fonts.json": JSON.stringify({ fonts: [{ file: "a.woff2" }, { file: "../b.woff2" }, { file: "https://other.test/c.woff2" }, { file: "Arimo-wght.woff2" }] }) });
    const store = createFontStore({ url: "http://host.test/cjk" }, fetcher);
    const latin = JSON.parse(text(store.latin)) as { fonts: { file: string; family: string; weight: unknown }[] };
    expect(latin.fonts).toHaveLength(10);
    expect(latin.fonts[0]).toMatchObject({ file: "Arimo-wght.woff2", family: "Arimo", weight: [400, 700] });
    const index = JSON.parse(text((await store.index())!)) as { fonts: { file: string }[] };
    expect(index.fonts.map((f) => f.file)).toEqual(["a.woff2"]);
  });

  it("fetches a file once, and gives a failed or wrong one as no bytes, saying it once", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { asked, fetcher } = server({
      "fonts.json": JSON.stringify({ fonts: [{ file: "good", sha256: await hashOf("font") }, { file: "bad", sha256: "0".repeat(64) }, { file: "gone" }] }),
      good: "font",
      bad: "font",
    });
    const store = createFontStore({ url: "http://host.test/cjk/" }, fetcher);
    await store.index();
    await store.index();
    expect(text(await store.file("good"))).toBe("font");
    await store.file("good");
    for (const name of ["bad", "gone", "gone", "bad"]) expect(await store.file(name)).toHaveLength(0);
    expect(asked).toEqual(["fonts.json", "good", "bad", "gone"]);
    expect(warn).toHaveBeenCalledTimes(2);
    warn.mockRestore();
  });

  it("asks each file of the first folder that lists it, and none for a file of neither", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const index = (...files: [string, string?][]) => JSON.stringify({ fonts: files.map(([file, sha256]) => ({ file, sha256 })) });
    const served: Record<string, string> = {
      "http://host.test/fonts/fonts.json": index(["thai"], ["both", await hashOf("first")]),
      "http://cdn.test/cjk/fonts.json": index(["jp", await hashOf("japanese")], ["both", await hashOf("second")]),
      "http://host.test/fonts/thai": "thai",
      "http://host.test/fonts/both": "first",
      "http://cdn.test/cjk/jp": "japanese",
      "http://cdn.test/cjk/both": "second",
    };
    const asked: string[] = [];
    const fetcher = (async (input: RequestInfo | URL) => {
      asked.push(String(input));
      return served[String(input)] === undefined ? answer("", 404) : answer(served[String(input)]!);
    }) as typeof fetch;
    const store = createFontStore({ url: ["http://host.test/fonts", "http://cdn.test/cjk/", "http://host.test/fonts"] }, fetcher);
    const fonts = (JSON.parse(text((await store.index())!)) as { fonts: { file: string }[] }).fonts;
    expect(fonts.map((f) => f.file)).toEqual(["thai", "both", "jp"]);
    expect(text(await store.file("jp"))).toBe("japanese");
    expect(text(await store.file("both"))).toBe("first");
    expect(await store.file("none")).toHaveLength(0);
    expect(asked).toEqual(["http://host.test/fonts/fonts.json", "http://cdn.test/cjk/fonts.json", "http://cdn.test/cjk/jp", "http://host.test/fonts/both"]);
    warn.mockRestore();
  });

  it("goes on with the folders that answer, and asks the others once", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const asked: string[] = [];
    const fetcher = (async (input: RequestInfo | URL) => {
      asked.push(String(input));
      return String(input) === "http://host.test/fonts/fonts.json" ? answer('{"fonts":[{"file":"thai"}]}') : answer("", 404);
    }) as typeof fetch;
    const store = createFontStore({ url: ["http://", "http://host.test/gone", "http://host.test/fonts"] }, fetcher);
    for (let i = 0; i < 2; i++) expect(text((await store.index())!)).toBe('{"fonts":[{"file":"thai"}]}');
    expect(asked).toEqual(["http://host.test/gone/fonts.json", "http://host.test/fonts/fonts.json"]);
    expect(warn).toHaveBeenCalledTimes(2);
    expect(createFontStore({ url: [] }, fetcher).hasPackage).toBe(false);
    warn.mockRestore();
  });

  it("asks for nothing without a package, and for a Latin file where the host says", async () => {
    const { asked, fetcher } = server({ "Tinos-Bold.woff2": "tinos" });
    const store = createFontStore({ latinUrl: "http://host.test/fonts" }, fetcher);
    expect(await store.index()).toBeNull();
    expect(asked).toEqual([]);
    expect(text(await store.file("Tinos-Bold.woff2"))).toBe("tinos");
    expect(fetcher).toHaveBeenCalledWith("http://host.test/fonts/Tinos-Bold.woff2", expect.anything());
  });

  it("gives a file that has not come in time as empty, and waits without end with 0", async () => {
    vi.useFakeTimers();
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const never = ((_: unknown, init?: RequestInit) =>
      new Promise((_resolve, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)))) as typeof fetch;
    const limited: number[] = [];
    void createFontStore({ timeoutMs: 100 }, never).file("Tinos-Bold.woff2").then((b) => limited.push(b.length));
    const byDefault: number[] = [];
    void createFontStore({}, never).file("Tinos-Bold.woff2").then((b) => byDefault.push(b.length));
    const unlimited: number[] = [];
    void createFontStore({ timeoutMs: 0 }, never).file("Tinos-Bold.woff2").then((b) => unlimited.push(b.length));
    await vi.advanceTimersByTimeAsync(100);
    expect([limited, byDefault]).toEqual([[0], []]);
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect([byDefault, unlimited]).toEqual([[0], []]);
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("gives the CMaps as the build's file only, from beside the Latin fonts where the host says", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const file = readFileSync("../exav-render-pdf/src/hayro/cmap/assets/cmaps.brotli");
    const serving = (bytes: Uint8Array) => vi.fn(async () => new Response(bytes as Uint8Array<ArrayBuffer>)) as unknown as typeof fetch;
    const fetcher = serving(new Uint8Array(file));
    expect(await createFontStore({ latinUrl: "http://host.test/fonts" }, fetcher).file("cmaps.brotli")).toHaveLength(file.length);
    expect(fetcher).toHaveBeenCalledWith("http://host.test/fonts/cmaps.brotli", expect.anything());
    expect(await createFontStore({}, serving(new Uint8Array(file.subarray(1)))).file("cmaps.brotli")).toHaveLength(0);
    warn.mockRestore();
  });

  it("reads a standard font from beside the Latin fonts, and lists all of them to copy", async () => {
    const fetcher = vi.fn(async () => new Response("foxit")) as unknown as typeof fetch;
    expect(text(await createFontStore({ latinUrl: "http://host.test/fonts" }, fetcher).file("FoxitSerifBold.pfb"))).toBe("foxit");
    expect(fetcher).toHaveBeenCalledWith("http://host.test/fonts/FoxitSerifBold.pfb", expect.anything());
    const listed = packagedUrls({ latinUrl: "http://host.test/fonts" });
    expect(listed.filter((url) => url.endsWith(".pfb"))).toHaveLength(14);
    for (const name of readdirSync("../exav-render-pdf/src/hayro/font/assets").filter((f) => f.endsWith(".pfb")))
      expect(listed).toContain(`http://host.test/fonts/${name}`);
  });
});

/**
 * A worker whose page 1 lacks a character: its first recording wants `wanted`,
 * and once fonts are applied nothing. `glyphs` are what no file has, of which
 * the device has `had`.
 */
function lacking(wanted: string[], glyphs: number[] = [], had = 0) {
  const got: ToWorker[] = [];
  let applied = false;
  const start = () => {
    const w = {
      onmessage: null as null | ((e: { data: FromWorker }) => void),
      terminate() {},
      postMessage(m: ToWorker) {
        got.push(m);
        const say = (data: FromWorker) => queueMicrotask(() => w.onmessage!({ data }));
        if (m.type === "open") {
          say({ type: "loaded" });
          say({ type: "opened", pages: 1, sizes: new Float64Array([10, 10]), warnings: [] });
        } else if (m.type === "apply-fonts") applied = true;
        else if (m.type === "draw-glyphs") say({ type: "glyphs-given", given: had });
        else if (m.type === "draw") {
          if (!applied) say({ type: "fonts", page: 0, wanted, lacking: true, glyphs: Uint32Array.from(glyphs) });
          say({ type: "tile", id: m.id, x: 0, y: 0, width: 1, height: 1, image: new ArrayBuffer(4), gaps: applied ? "" : "a font is missing: its text is not drawn as written", fonts: !applied });
          say({ type: "done", id: m.id });
        }
      },
    };
    return w as unknown as Worker;
  };
  return { got, start };
}

describe("a page that lacks characters", () => {
  it("is shown at once, then drawn again with the fonts, and warns of nothing", async () => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    const { asked, fetcher } = server({ "Arimo-wght.woff2": "font" });
    vi.stubGlobal("fetch", fetcher);
    const { got, start } = lacking(["Arimo-wght.woff2"]);
    const doc = await createPdfEngine({ createWorker: start, fonts: { latinUrl: "http://host.test/" } }).open({ data: new Uint8Array(1) });
    expect(await doc.renderPageTo(document.createElement("canvas"), 1, 10)).toBe(true);
    await vi.waitFor(() => expect(got.filter((m) => m.type === "draw")).toHaveLength(2));
    expect(got.map((m) => m.type)).toEqual(["set-fonts", "open", "draw", "add-font", "apply-fonts", "draw"]);
    expect(asked).toEqual(["Arimo-wght.woff2"]);
    expect(doc.warnings!.get()).toEqual([]);
    doc.destroy();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("reads the package's index first, and gives it to the worker without a font", async () => {
    const { asked, fetcher } = server({ "fonts.json": '{"fonts":[{"file":"jp"}]}', jp: "font" });
    vi.stubGlobal("fetch", fetcher);
    const { got, start } = lacking(["jp"]);
    const doc = await createPdfEngine({ createWorker: start, fonts: { url: "http://host.test/cjk/" } }).open({ data: new Uint8Array(1) });
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    await doc.renderPageTo(document.createElement("canvas"), 1, 10);
    await vi.waitFor(() => expect(got.filter((m) => m.type === "apply-fonts")).toHaveLength(1));
    // The index alone: the worker says again what it lacks with the package listed.
    expect(asked).toEqual(["fonts.json"]);
    // Another realm's ArrayBuffer under jsdom: its class is not asked.
    expect((got.filter((m) => m.type === "set-fonts").at(-1) as { package: ArrayBuffer | null }).package).not.toBeNull();
    doc.destroy();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("is drawn again with the device's glyphs, and warns of nothing", async () => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    const { got, start } = lacking([], [0x3042, 1, 128], 1);
    const doc = await createPdfEngine({ createWorker: start }).open({ data: new Uint8Array(1) });
    await doc.renderPageTo(document.createElement("canvas"), 1, 10);
    await vi.waitFor(() => expect(got.filter((m) => m.type === "draw")).toHaveLength(2));
    expect(got.map((m) => m.type)).toEqual(["set-fonts", "open", "draw", "draw-glyphs", "apply-fonts", "draw"]);
    expect(doc.warnings!.get()).toEqual([]);
    doc.destroy();
    vi.restoreAllMocks();
  });

  it("says the font is missing when nothing more comes", async () => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    const { start } = lacking([]);
    const doc = await createPdfEngine({ createWorker: start }).open({ data: new Uint8Array(1) });
    await doc.renderPageTo(document.createElement("canvas"), 1, 10);
    await vi.waitFor(() => expect(doc.warnings!.get()).toEqual([{ key: "pdf_font_missing", count: 1 }]));
    doc.destroy();
    vi.restoreAllMocks();
  });
});
