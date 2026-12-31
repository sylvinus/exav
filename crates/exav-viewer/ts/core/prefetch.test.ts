// @vitest-environment jsdom
// What `prefetch` fetches: the workers a format names, its chunks and its
// URLs, the detection's, and those of what a converted file is shown as. That
// the lists are whole is for the browsers to say (e2e/offline.spec.ts).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { allPlugins } from "../all.js";
import { FONT_FILES } from "../cad/renderer/fonts.js";
import { video } from "../media/index.js";
import * as office from "../office/index.js";
import { BUILTIN_ORDER, CONVERTED_FORMATS } from "./formats.js";
import { fetchNeeds, prefetchFormats, type Prefetched } from "./prefetch.js";
import type { BuiltinPlugin, FormatPlugin } from "./types.js";

/** The scripts of the workers started, each of which says `answer`. */
let started: { script: string; terminated: boolean }[];
let answer: (script: string) => object;

beforeEach(() => {
  started = [];
  answer = () => ({ type: "loaded" });
  vi.stubGlobal(
    "Worker",
    class {
      onmessage: ((event: MessageEvent) => void) | null = null;
      onerror: ((event: { message: string }) => void) | null = null;
      script: string;
      terminated = false;
      constructor(url: string | URL) {
        this.script = String(url).split("/").pop()!.split("?")[0]!;
        started.push(this);
        queueMicrotask(() => this.onmessage?.({ data: answer(this.script) } as MessageEvent));
      }
      terminate() {
        this.terminated = true;
      }
    },
  );
  vi.stubGlobal("fetch", vi.fn(async () => new Response("x")));
  vi.spyOn(console, "warn").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const scripts = () => started.map((w) => w.script.replace(/\.worker\.[jt]s$/, ""));
const worker = (name: string) => () => new Worker(`/${name}.worker.js`);

const plugin = (id: string, over: Partial<BuiltinPlugin> = {}): FormatPlugin => ({ id, match: {}, capabilities: [], options: {}, load: vi.fn(), ...over }) as FormatPlugin;
const run = (plugins: FormatPlugin[], ids: string[], done?: Prefetched) => prefetchFormats(plugins, ids, (p) => p.load(), "/a/", done);

describe("fetchNeeds", () => {
  it("loads the chunks, starts each worker until its module is there, and gives the URLs", async () => {
    const chunk = vi.fn(async () => {});
    expect(await fetchNeeds({ workers: [worker("one"), worker("two")], chunks: [chunk], urls: ["/font"] })).toEqual(["/font"]);
    expect(chunk).toHaveBeenCalledOnce();
    expect(started.map((w) => [w.script, w.terminated])).toEqual([["one.worker.js", true], ["two.worker.js", true]]);
  });

  it("fails with what a worker says of its module", async () => {
    answer = () => ({ type: "unavailable", message: "no module" });
    await expect(fetchNeeds({ workers: [worker("one")] })).rejects.toThrow("no module");
    expect(started[0]!.terminated).toBe(true);
  });

  it("fetches nothing where no engine can run", async () => {
    vi.stubGlobal("Worker", undefined);
    expect(await fetchNeeds({ workers: [worker("one")], urls: ["/font"] })).toEqual([]);
  });
});

describe("prefetchFormats", () => {
  it("fetches the detection once, with the first format", async () => {
    const done: Prefetched = new Set();
    expect(await run([plugin("a"), plugin("b")], ["a"], done)).toBe(true);
    expect(await run([plugin("a"), plugin("b")], ["b"], done)).toBe(true);
    expect(scripts()).toEqual(["sniff"]);
    expect([...done]).toEqual([null, "a", "b"]);
  });

  it("fetches nothing for formats that no plugin opens", async () => {
    expect(await run([plugin("a")], ["b"])).toBe(true);
    expect(started).toEqual([]);
  });

  it("fetches what a converted format is shown as, from that format's own plugin", async () => {
    const prefetch = vi.fn(async () => ["/shown"]);
    const plugins = [plugin("a", { shownAs: ["docx"] }), plugin("docx", { prefetch }), plugin("b")];
    expect(await run(plugins, ["a"])).toBe(true);
    expect(plugins.map((p) => vi.mocked(p.load).mock.calls.length)).toEqual([1, 1, 0]);
    expect(fetch).toHaveBeenCalledExactlyOnceWith("/shown");
  });

  it("leaves only what failed to be fetched again", async () => {
    const done: Prefetched = new Set();
    const plugins = [plugin("a", { prefetch: () => fetchNeeds({ workers: [worker("one")] }) }), plugin("b")];
    answer = (script) => (script === "one.worker.js" ? { type: "unavailable", message: "no module" } : { type: "loaded" });
    expect(await run(plugins, ["a", "b"], done)).toBe(false);
    expect([...done]).toEqual([null, "b"]);
    answer = () => ({ type: "loaded" });
    expect(await run(plugins, ["a", "b"], done)).toBe(true);
    expect(scripts()).toEqual(["sniff", "one", "one"]);
  });
});

describe("the built-in formats", () => {
  const CONVERTER = "https://converter.test/index.js";
  type Make = (options?: office.ConversionOptions) => BuiltinPlugin<any>;
  const converted = (options?: office.ConversionOptions) => CONVERTED_FORMATS.map((id) => (office as unknown as Record<string, Make>)[id]!(options));

  it("all say what they fetch", () => {
    const plugins = [...allPlugins(), ...converted()];
    expect(plugins.map((p) => p.id).sort()).toEqual([...BUILTIN_ORDER].sort());
    for (const p of plugins) expect(p.prefetch, p.id).toBeTypeOf("function");
  });

  it("do not compile without saying it", () => {
    const { prefetch, ...rest } = video();
    // @ts-expect-error: `prefetch` is required of a built-in format (`npm run typecheck`).
    const silent: BuiltinPlugin<any> = rest;
    // A plugin of others may leave it out.
    const theirs: FormatPlugin<any> = rest;
    expect([silent.prefetch, theirs.prefetch]).toEqual([undefined, undefined]);
    expect(prefetch).toBeTypeOf("function");
  });

  it("start the workers of the format asked for, and not another's", async () => {
    const of = async (id: string) => {
      started = [];
      const plugins = [...allPlugins(), ...converted()];
      expect(await run(plugins, [id])).toBe(true);
      return scripts().sort();
    };
    expect(await of("docx")).toEqual(["sniff", "word", "zip"]);
    expect(await of("doc")).toEqual(["docs", "sniff", "word", "zip", "zip"]);
    expect(await of("csv")).toEqual(["sheet", "sniff", "table"]);
    expect(await of("odg")).toEqual(["deck", "slides", "sniff", "zip", "zip"]);
    expect(await of("invoice")).toEqual(["invoice", "sniff", "text"]);
    expect(await of("video")).toEqual(["sniff"]);
    // No converter of the package reads it, and there is no other.
    expect(await of("publisher")).toEqual(["sniff"]);
  });

  it("of Office fetch the viewer's fonts, and of the font packages the indexes alone", async () => {
    const of = (url: string | string[]) => office.docx({ fonts: { latinUrl: "https://host.test/latin", url } }).prefetch("/a/");
    const urls = await of("https://host.test/more");
    expect(urls.filter((u) => u.startsWith("https://host.test/latin/"))).toHaveLength(FONT_FILES.length);
    expect(urls.filter((u) => !u.startsWith("https://host.test/latin/"))).toEqual(["https://host.test/more/fonts.json"]);
    const both = await of(["https://host.test/more", "https://host.test/cjk/"]);
    expect(both.filter((u) => !u.startsWith("https://host.test/latin/"))).toEqual(["https://host.test/more/fonts.json", "https://host.test/cjk/fonts.json"]);
  });

  it("are shown as what their first converter makes", () => {
    const of = (options?: office.ConversionOptions) => Object.fromEntries(converted(options).map((p) => [p.id, p.shownAs]));
    expect(of()).toMatchObject({ xls: ["xlsx"], ppt: ["pptx"], visio: ["pptx"], doc: ["docx"], publisher: [] });
    expect(of({ externalConverter: CONVERTER })).toMatchObject({ xls: ["xlsx"], doc: ["pdf"], publisher: ["pdf"] });
    expect(of({ externalConverter: CONVERTER, converter: "external" })).toMatchObject({ xls: ["xlsx", "pdf"], ppt: ["pdf"] });
    // None is set: the package's converts all the same.
    expect(of({ converter: "external" })).toMatchObject({ xls: ["xlsx"], doc: ["docx"], publisher: [] });
  });
});
