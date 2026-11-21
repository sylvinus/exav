// The copy step against what the engines ask for at runtime, with the
// engines installed for the package's own tests.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it, vi } from "vitest";

import { FRAME_CSP, frameCsp } from "../frame/policy.js";
import { documentOptions } from "../pdf/engine.js";
import { collectAssets, frameFileBytes, frameFiles, packageDir, writeAssets } from "./assets.js";
import { exavViewer } from "./index.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const { assets, manifest } = collectAssets(root);
const copied = new Set(assets.map((a) => a.path));
const version = (name: string) => JSON.parse(fs.readFileSync(path.join(packageDir(name, root)!, "package.json"), "utf8")).version;

describe("collectAssets", () => {
  it("copies a file under every directory pdf.js is pointed at", () => {
    const options = documentOptions("/base/", version("pdfjs-dist"));
    for (const [key, url] of Object.entries(options).filter(([k]) => k.endsWith("Url"))) {
      const dir = (url as string).replace(/^\/base\//, "");
      expect([...copied].some((p) => p.startsWith(dir)), `${key}: ${url}`).toBe(true);
    }
  });

  it("copies the files pdf.js fetches by name", () => {
    const dir = `pdfjs/${version("pdfjs-dist")}/`;
    const wasm = documentOptions("/", version("pdfjs-dist")).wasmUrl.slice(1);
    // The ICC engine, the image decoders and a packed CMap pdf.js loads by name.
    for (const file of [
      `${wasm}qcms_bg.wasm`,
      `${wasm}openjpeg.wasm`,
      `${wasm}openjpeg_nowasm_fallback.js`,
      `${wasm}jbig2.wasm`,
      `${wasm}jbig2_nowasm_fallback.js`,
      `${dir}cmaps/UniJIS-UCS2-H.bcmap`,
      `${dir}standard_fonts/FoxitDingbats.pfb`,
    ])
      expect(copied.has(file), file).toBe(true);
  });

  it("puts this package's image decoders where pdf.js has OpenJPEG and PDFium's", () => {
    const pdfjs = packageDir("pdfjs-dist", root)!;
    const wasm = documentOptions("/", version("pdfjs-dist")).wasmUrl.slice(1);
    // Nothing of pdf.js's decoders is copied, their licences included...
    const theirs = assets.filter((a) => a.source.startsWith(pdfjs) && /openjpeg|jbig2/i.test(path.basename(a.source)));
    expect(theirs).toEqual([]);
    // ...though pdf.js ships them.
    for (const file of ["openjpeg.wasm", "openjpeg_nowasm_fallback.js", "jbig2.wasm", "jbig2_nowasm_fallback.js", "LICENSE_OPENJPEG", "LICENSE_JBIG2"]) expect(fs.existsSync(path.join(pdfjs, "wasm", file)), file).toBe(true);
    const at = (name: string) => assets.find((a) => a.path === `${wasm}${name}`)!.source;
    // The .wasm pdf.js tries first fails to compile: it is empty.
    for (const name of ["openjpeg.wasm", "jbig2.wasm"]) expect(fs.statSync(at(name)).size, name).toBe(0);
    // The fallback it then imports is this package's.
    expect(at("openjpeg_nowasm_fallback.js")).toBe(path.join(root, "wasm", "openjpeg_nowasm_fallback.js"));
    expect(at("jbig2_nowasm_fallback.js")).toBe(path.join(root, "wasm", "jbig2_nowasm_fallback.js"));
    // The ICC engine stays pdf.js's.
    expect(at("qcms_bg.wasm")).toBe(path.join(pdfjs, "wasm", "qcms_bg.wasm"));
    expect(wasm).toMatch(new RegExp(`^pdfjs/${version("pdfjs-dist").replace(/\./g, "\\.")}/wasm-[0-9a-f]{10}/$`));
  });

  it("keeps the ICC engine and PostScript functions on (`useWasm`)", () => {
    expect(documentOptions("/", "6.0.0").useWasm).toBe(true);
  });

  it("leaves out the scripting sandbox's JavaScript engine, which is never loaded", () => {
    expect([...copied].filter((p) => p.includes("quickjs"))).toEqual([]);
    // It is there to leave out.
    expect(fs.existsSync(path.join(packageDir("pdfjs-dist", root)!, "wasm", "quickjs-eval.wasm"))).toBe(true);
  });

  it("copies nothing for the IFC and STL engines, which are the package's own, nor any external converter by default", () => {
    expect([...copied].filter((p) => !p.startsWith("pdfjs/"))).toEqual([]);
    expect(manifest.converters).toBeUndefined();
  });

  it("lists every copied file in the manifest, each copied from a file that exists", () => {
    expect([...manifest.all].sort()).toEqual([...copied].sort());
    for (const a of assets) expect(fs.statSync(a.source).isFile()).toBe(true);
  });
});

// pdf.js 6.5 calls the decoder fallbacks with the imports of its Emscripten
// glue, and the glue reads their exports by minified names that change with
// each pdf.js build: the copy step writes the host's into the fallbacks.
describe("the decoder fallbacks, for the host's pdf.js", () => {
  const newest = packageDir("pdfjs-dist-6.5", root)!;
  const dirs: string[] = [];
  afterAll(() => dirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));

  /** A project whose `pdfjs-dist` is the package at `pdfjs`, or a copy of its workers (and version) edited by `edit`. */
  function project(pdfjs: string, edit?: (file: string, text: string) => string) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pdfjs-host-"));
    dirs.push(dir);
    const to = path.join(dir, "node_modules", "pdfjs-dist");
    fs.mkdirSync(path.dirname(to), { recursive: true });
    if (!edit) fs.symlinkSync(pdfjs, to, "dir");
    else {
      fs.cpSync(path.join(pdfjs, "package.json"), path.join(to, "package.json"));
      for (const file of ["build/pdf.worker.mjs", "legacy/build/pdf.worker.mjs"]) {
        fs.mkdirSync(path.dirname(path.join(to, file)), { recursive: true });
        fs.writeFileSync(path.join(to, file), edit(file, fs.readFileSync(path.join(pdfjs, file), "utf8")));
      }
    }
    return dir;
  }
  const fallback = (list: { path: string; bytes?: Buffer }[], name = "openjpeg") => list.find((a) => a.path.endsWith(`/${name}_nowasm_fallback.js`))!;
  /** The names a fallback was given. */
  const abiOf = (bytes: Buffer | undefined) => JSON.parse(/^const PDFJS_ABI = (\{.*\});$/m.exec(bytes?.toString("utf8") ?? "")![1]!);

  it("are tried with the two ends of the peer range installed (pdfjs-dist, and pdfjs-dist-6.5 as an alias)", () => {
    const peer = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).peerDependencies["pdfjs-dist"] as string;
    const range = /^>=(\d+)\.(\d+)\.(\d+) <(\d+)$/.exec(peer);
    expect(range, peer).not.toBeNull();
    const [major, minor, patch, below] = range!.slice(1).map(Number) as [number, number, number, number];
    expect(version("pdfjs-dist")).toBe(`${major}.${minor}.${patch}`);
    const [m, n, p] = (JSON.parse(fs.readFileSync(path.join(newest, "package.json"), "utf8")).version as string).split(".").map(Number) as [number, number, number];
    // Within the range, and after its lower end.
    expect(m).toBe(below - 1);
    expect(m > major || n > minor || (n === minor && p > patch)).toBe(true);
  });

  it("are given the names of pdf.js 6.5's glue, read off its worker", () => {
    const { assets } = collectAssets(project(newest));
    const jp2 = abiOf(fallback(assets).bytes);
    expect(jp2.exports).toMatchObject({ memory: "i", ctors: "j", _malloc: "k", _free: "l", _jp2_decode: "m" });
    expect(jp2.imports).toMatchObject({ _emscripten_resize_heap: "c", _setImageData: "f", _storeErrorMessage: "a" });
    const jbig2 = abiOf(fallback(assets, "jbig2").bytes);
    expect(jbig2.exports).toMatchObject({ memory: "i", ctors: "j", _malloc: "k", _free: "l", _jbig2_decode: "m", _ccitt_decode: "n" });
    expect(jbig2.imports).toMatchObject({ _emscripten_resize_heap: "b", _setImageData: "h" });
    // The rest of the file as built, and no other line to fill in.
    const built = fs.readFileSync(path.join(root, "wasm", "openjpeg_nowasm_fallback.js"), "utf8");
    expect(fallback(assets).bytes!.toString("utf8").replace(/^const PDFJS_ABI = .*$/m, "const PDFJS_ABI = null;")).toBe(built);
  });

  it("are left as built for pdf.js 6.4, which calls them with no argument", () => {
    for (const name of ["openjpeg", "jbig2"]) expect(fallback(assets, name).bytes, name).toBeUndefined();
  });

  it("are written to the frame app as the copy step gives them", () => {
    const { assets: given } = collectAssets(project(newest));
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "frame-app-"));
    dirs.push(out);
    writeAssets(out, given);
    const fallbacks = given.filter((a) => a.path.endsWith("_nowasm_fallback.js"));
    // For pdf.js 6.5 the bytes are not the source file's.
    expect(fallbacks.length).toBe(2);
    for (const a of fallbacks) expect(a.bytes, a.path).toBeDefined();
    for (const a of given) {
      expect(fs.readFileSync(path.join(out, "exav-viewer", a.path)).equals(a.bytes ?? fs.readFileSync(a.source)), a.path).toBe(true);
    }
  });

  it("fail the copy, naming the pdf.js version and the name not found, where pdf.js could not use them", () => {
    const failing = (edit: (file: string, text: string) => string) => () => collectAssets(project(newest, edit));
    const only = (file: string, to: string) => (f: string, text: string) => (f === file ? to : text);
    // A name of the glue gone, from the worker the host runs.
    const glue = (f: string, text: string) => (f === "legacy/build/pdf.worker.mjs" ? text.replace('Module["_ccitt_decode"] = wasmExports["n"]', "") : text);
    expect(failing(glue)).toThrow(/pdfjs-dist 6\.5\.438: legacy\/build\/pdf\.worker\.mjs has no export _ccitt_decode in the Emscripten glue of JBig2/);
    // A way of calling the fallbacks that is not one of the two.
    const call = (f: string, text: string) => text.replace("exports: instantiate(imports)", "exports: instantiate({ imports })");
    expect(failing(call)).toThrow(/pdfjs-dist 6\.5\.438: build\/pdf\.worker\.mjs loads the decoder fallbacks in a way this package does not know/);
    // Two builds of pdf.js that name an export differently.
    const builds = (f: string, text: string) => (f === "legacy/build/pdf.worker.mjs" ? text.replace('Module["_jp2_decode"] = wasmExports["m"]', 'Module["_jp2_decode"] = wasmExports["z"]') : text);
    expect(failing(builds)).toThrow(/build\/pdf\.worker\.mjs and legacy\/build\/pdf\.worker\.mjs name the exports and imports of OpenJPEG differently/);
    expect(failing(only("build/pdf.worker.mjs", "// nothing"))).toThrow(/loads the decoder fallbacks in a way this package does not know/);
  });

  // The plugin's build, its development server and the command write the
  // bytes the copy step gives, not the source file's.
  const names6_5 = () => {
    const host = project(newest);
    const { assets } = collectAssets(host);
    return { host, file: fallback(assets).path };
  };

  it("are what the Vite plugin emits in a build", () => {
    const { host, file } = names6_5();
    const plugin = exavViewer() as unknown as { configResolved(c: object): void; generateBundle(this: object): void };
    plugin.configResolved({ root: host, base: "/" });
    const emitted = new Map<string, string | Uint8Array>();
    plugin.generateBundle.call({ emitFile: (f: { fileName: string; source: string | Uint8Array }) => emitted.set(f.fileName, f.source) });
    expect(Buffer.from(emitted.get(`exav-viewer/${file}`) as Uint8Array).toString("utf8")).toMatch(/^const PDFJS_ABI = \{/m);
  });

  it("are what the Vite plugin serves in development", () => {
    const { host, file } = names6_5();
    const plugin = exavViewer() as unknown as { configResolved(c: object): void; configureServer(s: object): void };
    plugin.configResolved({ root: host, base: "/" });
    const middlewares: ((req: object, res: object, next: () => void) => void)[] = [];
    plugin.configureServer({ middlewares: { use: (f: (typeof middlewares)[number]) => middlewares.push(f) } });
    let body: unknown;
    const res = { setHeader() {}, end: (b: unknown) => (body = b) };
    for (const use of middlewares) use({ url: `/exav-viewer/${file}` }, res, () => {});
    expect(Buffer.from(body as Uint8Array).toString("utf8")).toMatch(/^const PDFJS_ABI = \{/m);
  });

  it("are what the exav-viewer-assets command writes", async () => {
    const { host, file } = names6_5();
    const out = path.join(host, "out");
    const argv = process.argv;
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    process.argv = [argv[0]!, "exav-viewer-assets", out, "--root", host];
    try {
      await import("./cli.js");
    } finally {
      process.argv = argv;
      log.mockRestore();
    }
    expect(fs.readFileSync(path.join(out, file), "utf8")).toMatch(/^const PDFJS_ABI = \{/m);
  });
});

/**
 * A project with an external converter installed: a package whose
 * package.json says which files it publishes, and files that it does not.
 */
function projectWithConverter(pkg: Record<string, unknown> = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "converter-"));
  const at = path.join(dir, "node_modules", "@acme", "to-pdf");
  const put = (f: string, text = f) => {
    fs.mkdirSync(path.dirname(path.join(at, f)), { recursive: true });
    fs.writeFileSync(path.join(at, f), text);
  };
  put("package.json", JSON.stringify({ name: "@acme/to-pdf", version: "1.2.3", exports: { ".": { types: "./js/index.d.ts", default: "./js/index.js" } }, files: ["js", "pkg/data.bin", "LICENSE", "README.md"], ...pkg }));
  for (const f of ["js/index.js", "js/run.js", "js/index.d.ts", "pkg/data.bin", "pkg/unpublished.bin", "LICENSE", "NOTICE", "README.md", "js/node_modules/dep/index.js", "tests/t.js"]) put(f);
  return { dir, remove: () => fs.rmSync(dir, { recursive: true }) };
}

describe("an external converter's copy", () => {
  it("copies what the package publishes, under its name and version, and records its entry", () => {
    const { dir, remove } = projectWithConverter();
    const { assets, manifest } = collectAssets(dir, { externalConverter: "@acme/to-pdf" });
    const base = "converters/acme__to-pdf/1.2.3/";
    expect(manifest.converters).toEqual({ "@acme/to-pdf": `${base}js/index.js` });
    expect(assets.map((a) => a.path).sort()).toEqual(["js/index.js", "js/run.js", "pkg/data.bin", "LICENSE", "NOTICE"].map((f) => `${base}${f}`).sort());
    expect(manifest.all).toEqual(assets.map((a) => a.path));
    remove();
  });

  it("finds the entry in `exports` as a string, or in `main`", () => {
    for (const pkg of [{ exports: "./js/index.js" }, { exports: { ".": "./js/index.js" } }, { exports: undefined, main: "js/index.js" }, { exports: { import: "./js/index.js" } }]) {
      const { dir, remove } = projectWithConverter(pkg);
      expect(collectAssets(dir, { externalConverter: "@acme/to-pdf" }).manifest.converters).toEqual({ "@acme/to-pdf": "converters/acme__to-pdf/1.2.3/js/index.js" });
      remove();
    }
  });

  it("fails when the package is not installed, or names no module", () => {
    const { dir, remove } = projectWithConverter({ exports: undefined, main: undefined });
    expect(() => collectAssets(dir, { externalConverter: "@acme/to-pdf" })).toThrow(/no entry module/);
    expect(() => collectAssets(dir, { externalConverter: "@acme/absent" })).toThrow(/not installed/);
    remove();
  });
});

describe("the frame app's files", () => {
  /** A page and a script as build-frame.mjs writes them. */
  const built = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "frame-"));
    fs.writeFileSync(path.join(dir, "index.html"), `<meta http-equiv="Content-Security-Policy" content="${FRAME_CSP}" />`);
    fs.writeFileSync(path.join(dir, "app.js"), 'console.log("content=")');
    return { dir, page: { source: path.join(dir, "index.html"), path: "index.html" }, script: { source: path.join(dir, "app.js"), path: "app.js" } };
  };

  it("publish the page with the frame's origin in its policy, the rest as built", () => {
    const { dir, page, script } = built();
    const html = frameFileBytes(page, "https://frame.example.com").toString("utf8");
    expect(html).toBe(`<meta http-equiv="Content-Security-Policy" content="${frameCsp("https://frame.example.com")}" />`);
    expect(frameFileBytes(page).equals(fs.readFileSync(page.source))).toBe(true);
    expect(frameFileBytes(script, "https://frame.example.com").equals(fs.readFileSync(script.source))).toBe(true);
    // The media and connect origins too, with or without the frame's own.
    const origins = { media: ["https://media.test"], connect: ["https://files.test"] };
    expect(frameFileBytes(page, undefined, origins).toString("utf8")).toBe(`<meta http-equiv="Content-Security-Policy" content="${frameCsp(undefined, origins)}" />`);
    expect(frameFileBytes(page, undefined, origins).toString("utf8")).toContain("media-src blob: https://media.test;");
    fs.rmSync(dir, { recursive: true });
  });

  it("refuse a page whose policy is not the one this package writes", () => {
    const { dir, page } = built();
    fs.writeFileSync(page.source, '<meta http-equiv="Content-Security-Policy" content="default-src *">');
    expect(() => frameFileBytes(page, "https://frame.example.com")).toThrow();
    // And an origin that is not one.
    fs.writeFileSync(page.source, `<meta content="${FRAME_CSP}">`);
    expect(() => frameFileBytes(page, "https://x.test; script-src *")).toThrow();
    fs.rmSync(dir, { recursive: true });
  });

  it.runIf(fs.existsSync(path.join(root, "dist", "frame", "app")))("are the built app, page and scripts", () => {
    const paths = frameFiles().map((f) => f.path);
    for (const f of ["index.html", "app.js", "cad.worker.js", "pdfjs.worker.js", "ranges.worker.js", "exav-viewer/manifest.json"]) expect(paths, f).toContain(f);
    // No external converter is in the package's frame app: its host adds one.
    expect(paths.some((p) => p.includes("converters/"))).toBe(false);
  });

  it.runIf(fs.existsSync(path.join(root, "dist", "frame", "app")))("get an external converter from the host's packages, and a manifest that names it", () => {
    const { dir, remove } = projectWithConverter();
    const files = frameFiles(dir, "@acme/to-pdf");
    const base = "converters/acme__to-pdf/1.2.3/";
    expect(files.map((f) => f.path)).toContain(`exav-viewer/${base}pkg/data.bin`);
    const manifestFile = files.find((f) => f.path === "exav-viewer/manifest.json")!;
    const m = JSON.parse(frameFileBytes(manifestFile).toString("utf8"));
    expect(m.converters).toEqual({ "@acme/to-pdf": `${base}js/index.js` });
    expect(m.dirs.pdfjs).toMatch(/^pdfjs\//);
    expect(m.all).toContain(`${base}js/run.js`);
    // Without a name, the app's own files alone.
    expect(frameFiles(dir).some((f) => f.path.includes("converters/"))).toBe(false);
    remove();
  });
});
