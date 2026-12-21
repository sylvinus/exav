// @vitest-environment node
// This package's stand-ins for pdf.js's OpenJPEG and PDFium decoders
// (wasm/*_nowasm_fallback.js, from `npm run build:wasm`), called as pdf.js
// calls them, against pdf.js's own: its `*_nowasm_fallback.js`, the same C and
// C++ as its .wasm compiled to JavaScript, run as black boxes. The streams and
// the parameters pdf.js passes for each are e2e/fixtures/pdf-images/ (see
// make.py there).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

import { collectAssets, packageDir } from "../vite/assets.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const fixtures = path.join(root, "e2e", "fixtures", "pdf-images");
const fixture = (name: string) => new Uint8Array(fs.readFileSync(path.join(fixtures, name)));

interface Decoder {
  _malloc(size: number): number;
  _free(ptr: number): void;
  writeArrayToMemory(array: Uint8Array, ptr: number): void;
  _jp2_decode?(ptr: number, size: number, numComponents: number, indexed: boolean, smask: boolean, reducePower: number, padComponents?: boolean): number;
  _jbig2_decode?(ptr: number, size: number, width: number, height: number, globalsPtr: number, globalsSize: number): void;
  _ccitt_decode?(ptr: number, size: number, width: number, height: number, k: number, eol: number, align: number, blackIs1: number, columns: number, rows: number): void;
  imageData: Uint8Array | Uint8ClampedArray | null;
  errorMessages?: string;
}

const load = async (file: string): Promise<Decoder> => (await import(/* @vite-ignore */ pathToFileURL(file).href)).default();
const ours = {
  jpx: load(path.join(root, "wasm", "openjpeg_nowasm_fallback.js")),
  jbig2: load(path.join(root, "wasm", "jbig2_nowasm_fallback.js")),
};
const pdfjs = path.join(root, "node_modules", "pdfjs-dist", "wasm");
const theirs = {
  jpx: load(path.join(pdfjs, "openjpeg_nowasm_fallback.js")),
  jbig2: load(path.join(pdfjs, "jbig2_nowasm_fallback.js")),
};

type Outcome = { data: Uint8Array | Uint8ClampedArray | null; type: string | null; failed: boolean; message?: string };

/** `JpxImage.decode` and `JBig2CCITTFaxImage.decode`, as pdf.js 6 makes them. */
function jpx(m: Decoder, bytes: Uint8Array, nc: number, indexed: boolean, smask: boolean, reducePower: number, pad?: boolean): Outcome {
  const ptr = m._malloc(bytes.length);
  m.writeArrayToMemory(bytes, ptr);
  const ret = pad === undefined ? m._jp2_decode!(ptr, bytes.length, nc, indexed, smask, reducePower) : m._jp2_decode!(ptr, bytes.length, nc, indexed, smask, reducePower, pad);
  m._free(ptr);
  const data = m.imageData;
  m.imageData = null;
  const failed = ret !== 0;
  const message = m.errorMessages;
  if (failed) {
    expect(typeof m.errorMessages).toBe("string");
    delete m.errorMessages;
  }
  return { data, type: data?.constructor.name ?? null, failed, message };
}

function bilevel(m: Decoder, bytes: Uint8Array, width: number, height: number, globals?: Uint8Array, ccitt?: number[]): Outcome {
  const ptr = m._malloc(bytes.length);
  m.writeArrayToMemory(bytes, ptr);
  let g = 0;
  if (globals?.length) {
    g = m._malloc(globals.length);
    m.writeArrayToMemory(globals, g);
  }
  if (ccitt) m._ccitt_decode!(ptr, bytes.length, width, height, ...(ccitt as [number, number, number, number, number, number]));
  else m._jbig2_decode!(ptr, bytes.length, width, height, g, globals?.length ?? 0);
  m._free(ptr);
  if (g) m._free(g);
  const data = m.imageData;
  m.imageData = null;
  return { data, type: data?.constructor.name ?? null, failed: !data };
}

interface Case {
  pdf: string;
  stream: string;
  filter: "jpx" | "jbig2" | "ccitt";
  numComponents?: number;
  isIndexedColormap?: boolean;
  smaskInData?: boolean;
  width?: number;
  height?: number;
  globals?: string;
  K?: number;
  EndOfLine?: boolean;
  EncodedByteAlign?: boolean;
  BlackIs1?: boolean;
  Columns?: number;
  Rows?: number;
}
const cases: Case[] = JSON.parse(fs.readFileSync(path.join(fixtures, "cases.json"), "utf8"));

function same(a: Outcome, b: Outcome, what: string) {
  expect(a.failed, what).toBe(b.failed);
  expect(a.type, what).toBe(b.type);
  if (a.data && b.data) {
    expect(a.data.length, what).toBe(b.data.length);
    expect(Buffer.from(a.data.buffer, a.data.byteOffset, a.data.length).equals(Buffer.from(b.data.buffer, b.data.byteOffset, b.data.length)), what).toBe(true);
  }
}

describe("JPXDecode", () => {
  // Every layout pdf.js asks for, on every stream: lossless streams decode to
  // the same bytes as OpenJPEG gives.
  const streams = [...new Set(cases.filter((c) => c.filter === "jpx" && c.stream !== "lossy.jp2").map((c) => c.stream))];
  it.each(streams)("%s, in every layout, as OpenJPEG gives it", async (stream) => {
    const [a, b] = [await ours.jpx, await theirs.jpx];
    const bytes = fixture(stream);
    for (const nc of [0, 1, 3, 4])
      for (const indexed of [false, true])
        for (const smask of [false, true])
          for (const reducePower of [0, 1, 2]) {
            const what = `${stream} nc=${nc} indexed=${indexed} smask=${smask} reduce=${reducePower}`;
            same(jpx(a, bytes, nc, indexed, smask, reducePower), jpx(b, bytes, nc, indexed, smask, reducePower), what);
          }
  });

  it("decodes a lossy stream within a level of OpenJPEG", async () => {
    // Both reconstruct truncated coefficients at the middle of their
    // interval; rounding differs on a few samples.
    const bytes = fixture("lossy.jp2");
    const a = jpx(await ours.jpx, bytes, 0, false, false, 0).data!;
    const b = jpx(await theirs.jpx, bytes, 0, false, false, 0).data!;
    expect(a.length).toBe(b.length);
    let sum = 0;
    let max = 0;
    for (let i = 0; i < a.length; i++) {
      sum += Math.abs(a[i]! - b[i]!);
      max = Math.max(max, Math.abs(a[i]! - b[i]!));
    }
    expect(sum / a.length).toBeLessThan(0.01);
    expect(max).toBeLessThanOrEqual(1);
  });

  it("fails where OpenJPEG fails, with a message", async () => {
    const rgb = fixture("rgb.jp2");
    for (const [what, bytes] of [
      ["empty", new Uint8Array(0)],
      ["not JPEG 2000", new TextEncoder().encode("not an image, just text")],
      ["cut in half", rgb.subarray(0, rgb.length >> 1)],
      ["header only", rgb.subarray(0, 120)],
      ["no end of codestream", rgb.subarray(0, rgb.length - 2)],
    ] as const) {
      expect(jpx(await ours.jpx, bytes, 0, false, false, 0).failed, what).toBe(true);
      expect(jpx(await theirs.jpx, bytes, 0, false, false, 0).failed, what).toBe(true);
    }
  });
});

describe("JBIG2Decode and CCITTFaxDecode", () => {
  const bilevelCases = cases.filter((c) => c.filter !== "jpx");
  it.each(bilevelCases.map((c) => [c.pdf, c] as const))("%s, as PDFium gives it", async (_, c) => {
    const [a, b] = [await ours.jbig2, await theirs.jbig2];
    const bytes = fixture(c.stream);
    const globals = c.globals ? fixture(c.globals) : undefined;
    const ccitt = c.filter === "ccitt" ? [c.K!, +c.EndOfLine!, +c.EncodedByteAlign!, +c.BlackIs1!, c.Columns!, c.Rows!] : undefined;
    // At the image's size, and at others, which cut the page or pad it.
    for (const [w, h] of [[c.width!, c.height!], [c.width! - 9, c.height! - 5], [c.width! + 13, c.height! + 7]]) {
      if (ccitt && w > c.Columns!) continue; // PDFium reads past its row there
      same(bilevel(a, bytes, w!, h!, globals, ccitt), bilevel(b, bytes, w!, h!, globals, ccitt), `${c.pdf} ${w}x${h}`);
    }
  });

  it("fails where PDFium fails", async () => {
    const empty = new Uint8Array(0);
    expect(bilevel(await ours.jbig2, empty, 120, 64).failed).toBe(true);
    expect(bilevel(await theirs.jbig2, empty, 120, 64).failed).toBe(true);
  });

  it("draws a white page where PDFium fails on symbols it lacks", async () => {
    // Text regions without the symbols of their /JBIG2Globals: PDFium fails,
    // hayro-jbig2 decodes the regions with no symbol to draw.
    const symbols = fixture("symbol.jbig2");
    expect(bilevel(await theirs.jbig2, symbols, 120, 64).failed).toBe(true);
    const page = bilevel(await ours.jbig2, symbols, 120, 64);
    expect(page.failed).toBe(false);
    expect(page.data!.every((b) => b === 0xff)).toBe(true);
  });
});

describe("the module object", () => {
  it("hands out distinct, non-zero handles and frees them", async () => {
    const m = await ours.jpx;
    const [a, b] = [m._malloc(4), m._malloc(0)];
    expect(a).not.toBe(0);
    expect(b).not.toBe(a);
    m._free(a);
    m._free(b);
  });

  it("is a new decoder each time pdf.js asks for one", async () => {
    const mod = await import(/* @vite-ignore */ pathToFileURL(path.join(root, "wasm", "openjpeg_nowasm_fallback.js")).href);
    const [x, y] = [await mod.default(), await mod.default()];
    expect(x).not.toBe(y);
    expect(jpx(x, fixture("rgb.jp2"), 3, false, false, 0).data!.length).toBe(48 * 32 * 3);
  });
});

// pdf.js 6.5 calls a fallback with the imports of its Emscripten glue, and
// takes what comes back for the wasm instance's exports (mozilla/pdf.js#22175).
// The glue is made again here from the text of 6.5's own worker, and put around
// this package's fallback as the copy step writes it for that pdf.js and around
// pdf.js's own (the same C and C++ compiled to JavaScript): both answer the
// same calls.
const newest = packageDir("pdfjs-dist-6.5", root)!;
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "exav-pdfjs-"));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

interface Names {
  exports: Record<string, string>;
  imports: Record<string, string>;
}
type Instantiate = (imports: { a: Record<string, (...args: number[]) => unknown> }) => Record<string, any>;

/** Every name the glue of `fn` ("JBig2" or "OpenJPEG") reads from the exports and gives the imports. */
function glueNames(worker: string, fn: string): Names {
  const start = worker.indexOf(`async function ${fn}(`);
  const body = worker.slice(start, worker.indexOf("/* harmony default export */", start));
  const exports: Record<string, string> = {};
  for (const m of body.matchAll(/Module\["(_\w+)"\] = wasmExports\["(\w+)"\]/g)) exports[m[1]!] = m[2]!;
  exports.memory = /wasmMemory = wasmExports\["(\w+)"\]/.exec(body)![1]!;
  exports.ctors = /function initRuntime\(\) \{[^}]*?wasmExports\["(\w+)"\]\(\)/.exec(body)![1]!;
  const imports: Record<string, string> = {};
  for (const m of /var wasmImports = \{([^}]*)\}/.exec(body)![1]!.matchAll(/(\w+): (\w+)/g)) imports[m[2]!] = m[1]!;
  return { exports, imports };
}

/** The glue: a module object, as pdf.js uses it, over what `instantiate` gives for the imports it makes. */
function glue(instantiate: Instantiate, names: Names, kind: "jpx" | "jbig2"): Decoder {
  const m = { imageData: null } as Decoder;
  let memory: { buffer: ArrayBuffer; grow(pages: number): number };
  let heap8 = new Uint8Array(0);
  let heap32 = new Int32Array(0);
  const views = () => {
    heap8 = new Uint8Array(memory.buffer);
    heap32 = new Int32Array(memory.buffer);
  };
  const string = (ptr: number) => {
    let end = ptr;
    while (heap8[end]) end++;
    return new TextDecoder().decode(heap8.subarray(ptr, end));
  };
  const table: Record<string, (...args: number[]) => unknown> = {
    _emscripten_resize_heap(requested) {
      requested >>>= 0;
      const old = heap8.length;
      const max = 2147483648;
      if (requested > max) return false;
      for (let cut = 1; cut <= 4; cut *= 2) {
        const over = Math.min(old * (1 + 0.2 / cut), requested + 100663296);
        const size = Math.min(max, Math.ceil(Math.max(requested, over) / 65536) * 65536);
        try {
          memory.grow(((size - memory.buffer.byteLength + 65535) / 65536) | 0);
          views();
          return true;
        } catch {
          // A smaller step.
        }
      }
      return false;
    },
    _setImageData: (ptr, a, b, height) => {
      if (kind === "jpx") {
        m.imageData = new Uint8ClampedArray(heap8.slice(ptr, ptr + a).buffer);
      } else if (a === b) {
        m.imageData = new Uint8ClampedArray(heap8.subarray(ptr, ptr + b! * height!));
      } else {
        const image = new Uint8ClampedArray(a * height!);
        for (let src = ptr, dest = 0; dest < image.length; src += b!, dest += a) image.set(heap8.subarray(src, src + a), dest);
        m.imageData = image;
      }
    },
    _setLineData: (ptr, pitch, offset) => (m.imageData as Uint8ClampedArray).set(heap8.subarray(ptr, ptr + pitch), offset),
    _createImageData: (size) => (m.imageData = new Uint8ClampedArray(size)),
    _init_pixels: (size) => (m.imageData = new Uint8ClampedArray(size)),
    _copy_component: (ptr, index, count, pixels) => {
      const component = heap32.subarray(ptr >> 2, (ptr >> 2) + pixels);
      const image = m.imageData as Uint8ClampedArray;
      for (let i = 0, j = index; i < pixels; i++, j += count) image[j] = component[i]!;
    },
    _storeErrorMessage: (ptr) => {
      const message = string(ptr);
      m.errorMessages = m.errorMessages ? `${m.errorMessages}\n${message}` : message;
    },
  };
  // What the decoder does not need of the rest (the exit, the file descriptors) answers 0.
  const env = Object.fromEntries(Object.entries(names.imports).map(([name, key]) => [key, table[name] ?? (() => 0)]));
  const exports = instantiate({ a: env });
  memory = exports[names.exports.memory];
  views();
  exports[names.exports.ctors]();
  m._malloc = exports[names.exports._malloc];
  m._free = exports[names.exports._free];
  m.writeArrayToMemory = (array, ptr) => heap8.set(array, ptr);
  if (kind === "jpx") m._jp2_decode = exports[names.exports._jp2_decode];
  else {
    m._jbig2_decode = exports[names.exports._jbig2_decode];
    m._ccitt_decode = exports[names.exports._ccitt_decode];
  }
  return m;
}

/** This package's fallbacks as the copy step writes them for a host whose `pdfjs-dist` is `pdfjs`, imported from a copy. */
async function copied(pdfjs: string) {
  const host = fs.mkdtempSync(path.join(scratch, "host-"));
  fs.mkdirSync(path.join(host, "node_modules"));
  fs.symlinkSync(pdfjs, path.join(host, "node_modules", "pdfjs-dist"), "dir");
  const out: Record<"jpx" | "jbig2", Instantiate> = {} as never;
  for (const [kind, file] of [["jpx", "openjpeg_nowasm_fallback.js"], ["jbig2", "jbig2_nowasm_fallback.js"]] as const) {
    const asset = collectAssets(host).assets.find((a) => a.path.endsWith(`/${file}`))!;
    const to = path.join(host, file);
    fs.writeFileSync(to, asset.bytes ?? fs.readFileSync(asset.source));
    out[kind] = (await import(/* @vite-ignore */ pathToFileURL(to).href)).default;
  }
  return out;
}

const worker = fs.readFileSync(path.join(newest, "build", "pdf.worker.mjs"), "utf8");
const names = { jpx: glueNames(worker, "OpenJPEG"), jbig2: glueNames(worker, "JBig2") };
const from65 = await copied(newest);
const own65 = {
  jpx: (await import(/* @vite-ignore */ pathToFileURL(path.join(newest, "wasm", "openjpeg_nowasm_fallback.js")).href)).default as Instantiate,
  jbig2: (await import(/* @vite-ignore */ pathToFileURL(path.join(newest, "wasm", "jbig2_nowasm_fallback.js")).href)).default as Instantiate,
};
const pair = (kind: "jpx" | "jbig2") => [glue(from65[kind], names[kind], kind), glue(own65[kind], names[kind], kind)] as const;

describe("pdf.js 6.5's JPXDecode", () => {
  const layouts = fs.readdirSync(fixtures).filter((f) => /^layout-.*\.j2k$/.test(f));
  const streams = [...new Set([...cases.filter((c) => c.filter === "jpx" && c.stream !== "lossy.jp2").map((c) => c.stream), ...layouts])];
  it.each(streams)("%s, in every layout, as OpenJPEG gives it", (stream) => {
    const [a, b] = pair("jpx");
    const bytes = fixture(stream);
    for (const nc of [0, 1, 2, 3, 4, 5])
      for (const indexed of [false, true])
        for (const smask of [false, true])
          for (const reducePower of [0, 1]) {
            // Not layouts of the components, and as under 6.4: OpenJPEG's sYCC
            // conversion (color.c) gives the first row and column of an odd
            // image area offset no chroma, which this one does not, and a
            // reduced decode of an image area offset fails here
            // (tests/jpeg2000_jbig2.rs in exav-render).
            if (stream === "layout-ycc420-offset.j2k" && (nc === 0 || reducePower > 0)) continue;
            const what = `${stream} nc=${nc} indexed=${indexed} smask=${smask} reduce=${reducePower}`;
            same(jpx(a, bytes, nc, indexed, smask, reducePower, true), jpx(b, bytes, nc, indexed, smask, reducePower, true), what);
          }
  });

  it("fails where OpenJPEG fails, with a message", () => {
    const [a, b] = pair("jpx");
    const rgb = fixture("rgb.jp2");
    for (const [what, bytes] of [
      ["empty", new Uint8Array(0)],
      ["cut in half", rgb.subarray(0, rgb.length >> 1)],
      ["header only", rgb.subarray(0, 120)],
    ] as const) {
      expect(jpx(a, bytes, 3, false, false, 0, true).failed, what).toBe(true);
      expect(jpx(b, bytes, 3, false, false, 0, true).failed, what).toBe(true);
    }
  });

  it("fails with a message where it has no pixels (pdf.js did not ask to pad), rather than succeed with none", () => {
    const [a] = pair("jpx");
    const out = jpx(a, fixture("layout-2comps.j2k"), 2, false, false, 0, false);
    expect([out.failed, out.message]).toEqual([true, "Unsupported JPEG 2000 image"]);
  });

  it("will not answer without the names of the host's pdf.js", async () => {
    const raw = (await import(/* @vite-ignore */ pathToFileURL(path.join(root, "wasm", "openjpeg_nowasm_fallback.js")).href)).default as Instantiate;
    expect(() => raw({ a: {} })).toThrow(/PDFJS_ABI/);
  });
});

describe("pdf.js 6.5's JBIG2Decode and CCITTFaxDecode", () => {
  const bilevelCases = cases.filter((c) => c.filter !== "jpx");
  it.each(bilevelCases.map((c) => [c.pdf, c] as const))("%s, as PDFium gives it", (_, c) => {
    const [a, b] = pair("jbig2");
    const bytes = fixture(c.stream);
    const globals = c.globals ? fixture(c.globals) : undefined;
    const ccitt = c.filter === "ccitt" ? [c.K!, +c.EndOfLine!, +c.EncodedByteAlign!, +c.BlackIs1!, c.Columns!, c.Rows!] : undefined;
    for (const [w, h] of [[c.width!, c.height!], [c.width! - 9, c.height! - 5], [c.width! + 13, c.height! + 7]]) {
      if (ccitt && w > c.Columns!) continue;
      same(bilevel(a, bytes, w!, h!, globals, ccitt), bilevel(b, bytes, w!, h!, globals, ccitt), `${c.pdf} ${w}x${h}`);
    }
  });

  it("grows the memory it was given, through the glue, for a page of a few megabytes", () => {
    const [a, b] = pair("jbig2");
    const bytes = fixture("generic.jbig2");
    // 500 bytes a row, 2200 rows: more than the 1 MiB the instance starts with.
    const [width, height] = [4000, 2200];
    const ours = bilevel(a, bytes, width, height);
    expect(ours.data?.length).toBe(500 * height);
    same(ours, bilevel(b, bytes, width, height), "a large page");
  });
});
