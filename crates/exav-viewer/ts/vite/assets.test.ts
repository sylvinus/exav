// What is copied for a host: an external converter's files, and the frame app.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it, vi } from "vitest";

import { FRAME_CSP, frameCsp } from "../frame/policy.js";
import { collectAssets, frameFileBytes, frameFiles } from "./assets.js";
import { exavViewer } from "./index.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

describe("collectAssets", () => {
  it("copies nothing without an external converter", () => {
    expect(collectAssets(root)).toEqual({ assets: [], manifest: { dirs: {}, files: {}, all: [] } });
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
    for (const a of assets) expect(fs.statSync(a.source).isFile()).toBe(true);
    remove();
  });

  const file = "converters/acme__to-pdf/1.2.3/js/run.js";
  const options = { externalConverter: "@acme/to-pdf" };

  it("is what the Vite plugin emits in a build", () => {
    const { dir, remove } = projectWithConverter();
    const plugin = exavViewer(options) as unknown as { configResolved(c: object): void; generateBundle(this: object): void };
    plugin.configResolved({ root: dir, base: "/" });
    const emitted = new Map<string, string | Uint8Array>();
    plugin.generateBundle.call({ emitFile: (f: { fileName: string; source: string | Uint8Array }) => emitted.set(f.fileName, f.source) });
    expect(Buffer.from(emitted.get(`exav-viewer/${file}`)!).toString("utf8")).toBe("js/run.js");
    expect(JSON.parse(emitted.get("exav-viewer/manifest.json") as string).all).toContain(file);
    remove();
  });

  it("is what the Vite plugin serves in development", () => {
    const { dir, remove } = projectWithConverter();
    const plugin = exavViewer(options) as unknown as { configResolved(c: object): void; configureServer(s: object): void };
    plugin.configResolved({ root: dir, base: "/" });
    const middlewares: ((req: object, res: object, next: () => void) => void)[] = [];
    plugin.configureServer({ middlewares: { use: (f: (typeof middlewares)[number]) => middlewares.push(f) } });
    let body: unknown;
    const res = { setHeader() {}, end: (b: unknown) => (body = b) };
    for (const use of middlewares) use({ url: `/exav-viewer/${file}` }, res, () => {});
    expect(Buffer.from(body as Uint8Array).toString("utf8")).toBe("js/run.js");
    remove();
  });

  it("is what the exav-viewer-assets command writes", async () => {
    const { dir, remove } = projectWithConverter();
    const out = path.join(dir, "out");
    const argv = process.argv;
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    process.argv = [argv[0]!, "exav-viewer-assets", out, "--root", dir, "--external-converter", "@acme/to-pdf"];
    try {
      await import("./cli.js");
    } finally {
      process.argv = argv;
      log.mockRestore();
    }
    expect(fs.readFileSync(path.join(out, file), "utf8")).toBe("js/run.js");
    expect(JSON.parse(fs.readFileSync(path.join(out, "manifest.json"), "utf8")).all).toContain(file);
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
    for (const f of ["index.html", "app.js", "cad.worker.js", "exav.worker.js", "ranges.worker.js", "exav-viewer/manifest.json"]) expect(paths, f).toContain(f);
    // The engines, from the package's wasm/: every one, or those of the formats asked for.
    const engines = (formats?: ["pdf"]) => frameFiles(undefined, undefined, formats).filter((f) => /^exav_viewer_\w+_bg\.wasm$/.test(f.path));
    const packed = fs.readdirSync(path.join(root, "wasm")).filter((f) => f.endsWith("_bg.wasm"));
    expect(engines().map((f) => f.path).sort()).toEqual(packed.sort());
    for (const f of engines()) expect(f.source).toBe(path.join(root, "wasm", f.path));
    expect(engines(["pdf"]).map((f) => f.path)).toContain("exav_viewer_pdf_bg.wasm");
    expect(engines(["pdf"]).length).toBeLessThan(packed.length);
    // And the fonts and tables, in the one directory the frame reads them from.
    const fonts = frameFiles().filter((f) => f.path.startsWith("fonts/"));
    const named = (dir: string, pattern: RegExp) => fs.readdirSync(path.join(root, dir)).filter((f) => pattern.test(f)).map((f) => `fonts/${f}`);
    expect(fonts.map((f) => f.path).sort()).toEqual([...named("assets/fonts", /\.woff2$/), ...named("wasm", /\.(pfb|brotli)$/)].sort());
    for (const f of fonts) expect(fs.existsSync(f.source), f.source).toBe(true);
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
    expect(m.all).toContain(`${base}js/run.js`);
    // Without a name, the app's own files alone.
    expect(frameFiles(dir).some((f) => f.path.includes("converters/"))).toBe(false);
    remove();
  });

  it.runIf(fs.existsSync(path.join(root, "dist", "frame", "app")))("name the formats a frame for some of them opens, or every one", () => {
    const page = (formats?: ["pdf"]) => frameFileBytes(frameFiles(undefined, undefined, formats).find((f) => f.path === "index.html")!).toString("utf8");
    expect(page()).toContain('content="*"');
    expect(page(["pdf"])).toContain('content="pdf"');
  });
});
