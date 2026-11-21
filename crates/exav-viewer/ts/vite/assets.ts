/**
 * The files engines fetch by name at runtime, which no bundler can follow
 * from an import: pdf.js's CMaps, standard fonts, ICC profiles and image
 * decoders. Collected from the host's own
 * node_modules, so the versions match the libraries it bundles, and laid out
 * under `<package>/<version>/` so `assetBase` can be served immutable.
 *
 * The engines this package ships itself (its wasm, workers and fonts) are not
 * here: they are reached with `new URL(..., import.meta.url)`, which the
 * host's bundler follows.
 */
import fs from "node:fs";
import path from "node:path";

import { fileURLToPath } from "node:url";

import type { AssetManifest } from "../core/assets.js";
import type { BuiltinFormat } from "../core/types.js";
import { FRAME_CSP, frameCsp, type FrameOrigins } from "../frame/policy.js";
import { PDFJS_ASSET_DIRS, pdfjsAssetDir, pdfjsWasmDir } from "../pdf/assets.js";
import { checkFrameFormats, frameSubset, pageFor, type FrameFilesManifest } from "./subset.js";

/**
 * pdf.js's decoders this package replaces: its OpenJPEG and PDFium builds and
 * their licences, left out of the copy.
 */
export const PDFJS_REPLACED = /^(openjpeg|jbig2)[._]|^LICENSE_(PDFJS_)?(OPENJPEG|JBIG2)$/;

// The package's root, from dist/vite/ (or ts/vite/).
const own = (file: string) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", file);

/**
 * What takes their place in pdf.js's `wasmUrl`. pdf.js first instantiates
 * `openjpeg.wasm` (or `jbig2.wasm`), and on failure imports the fallback
 * module beside it: the `.wasm` it is given is empty, so that it fails at
 * once, with one warning and no request answered 404.
 */
const PDF_DECODER_FILES: Record<string, string> = {
  "openjpeg.wasm": own("assets/pdfjs/absent.wasm"),
  "openjpeg_nowasm_fallback.js": own("wasm/openjpeg_nowasm_fallback.js"),
  "jbig2.wasm": own("assets/pdfjs/absent.wasm"),
  "jbig2_nowasm_fallback.js": own("wasm/jbig2_nowasm_fallback.js"),
};

export interface Asset {
  /** Absolute path of the file to copy. */
  source: string;
  /** Where it goes, relative to `assetBase`. */
  path: string;
  /** Its bytes, when they are not the source's as they are. */
  bytes?: Buffer;
}

/**
 * The names by which pdf.js's Emscripten glue reads a decoder's exports
 * (`memory`, `ctors`, then each C function) and hands it its imports.
 * They are minified, and change with each pdf.js build.
 */
export interface PdfjsAbi {
  exports: Record<string, string>;
  imports: Record<string, string>;
}

/** The glue of each decoder fallback in pdf.js's worker, by the function that holds it. */
const PDFJS_GLUE: Record<string, { fn: string; exports: string[]; imports: string[] }> = {
  "openjpeg_nowasm_fallback.js": { fn: "OpenJPEG", exports: ["_malloc", "_free", "_jp2_decode"], imports: ["_emscripten_resize_heap", "_setImageData", "_storeErrorMessage"] },
  "jbig2_nowasm_fallback.js": { fn: "JBig2", exports: ["_malloc", "_free", "_jbig2_decode", "_ccitt_decode"], imports: ["_emscripten_resize_heap", "_setImageData"] },
};

/** pdf.js's worker, in the builds the host may run, which have the glue in plain text. */
const PDFJS_WORKERS = ["build/pdf.worker.mjs", "legacy/build/pdf.worker.mjs"];

/** The line of a fallback (scripts/pdf-decoder.template.js) that `withPdfjsAbi` fills in. */
const ABI_LINE = "const PDFJS_ABI = null;";

/**
 * How a pdf.js worker calls a decoder fallback: with no argument (up to 6.4),
 * or with the imports of its Emscripten glue, what it returns standing for the
 * wasm exports (from 6.5). Null when it is neither.
 */
function fallbackCall(worker: string): "none" | "imports" | null {
  const at = worker.indexOf("${this._noWasmFilename}`");
  if (at < 0) return null;
  // `const { default: instantiate } = await import(<comments> `...${this._noWasmFilename}`)`.
  const before = worker.slice(Math.max(0, at - 300), at).replace(/\/\*[\s\S]*?\*\//g, "");
  const named = /default:\s*(\w+)\s*\}\s*=\s*await import\s*\(\s*`[^`]*$/.exec(before)?.[1];
  const after = worker.slice(at, at + 250);
  if (named && new RegExp(`\\b${named}\\(\\s*\\w+\\s*\\)`).test(after)) return "imports";
  return /\.default\(\s*\)/.test(after) ? "none" : null;
}

/** What pdf.js's worker says of one decoder's glue, and the names it lacks. */
function glueAbi(worker: string, glue: { fn: string; exports: string[]; imports: string[] }): { abi: PdfjsAbi; missing: string[] } {
  const start = worker.indexOf(`async function ${glue.fn}(`);
  const end = worker.indexOf("/* harmony default export */", start);
  const body = start < 0 ? "" : worker.slice(start, end < 0 ? undefined : end);
  const abi: PdfjsAbi = { exports: {}, imports: {} };
  for (const [, name, key] of body.matchAll(/Module\["(_\w+)"\] = wasmExports\["(\w+)"\]/g)) abi.exports[name!] = key!;
  const memory = /wasmMemory = wasmExports\["(\w+)"\]/.exec(body)?.[1];
  const ctors = /function initRuntime\(\) \{[^}]*?wasmExports\["(\w+)"\]\(\)/.exec(body)?.[1];
  if (memory) abi.exports.memory = memory;
  if (ctors) abi.exports.ctors = ctors;
  for (const [, key, name] of (/var wasmImports = \{([^}]*)\}/.exec(body)?.[1] ?? "").matchAll(/(\w+): (\w+)/g)) abi.imports[name!] = key!;
  const missing = [...["memory", "ctors", ...glue.exports].filter((n) => !abi.exports[n]).map((n) => `export ${n}`), ...glue.imports.filter((n) => !abi.imports[n]).map((n) => `import ${n}`)];
  return { abi, missing };
}

/**
 * The names the decoder fallbacks must answer to under the host's pdf.js,
 * read off its worker, by fallback file. Null when pdf.js calls them with no
 * argument (up to 6.4), which needs none. Throws when pdf.js calls them in a
 * way this package does not know, or when a name is not found: fallbacks that
 * pdf.js could not use would drop every image they decode.
 */
function pdfjsAbis(pdfjs: string, version: string): Map<string, PdfjsAbi> | null {
  const fail = (what: string) => new Error(`pdfjs-dist ${version}: ${what}. @exav/viewer cannot give pdf.js its JPEG 2000, JBIG2 and CCITT decoders, and pdf.js would drop those images`);
  const workers = PDFJS_WORKERS.filter((f) => fs.existsSync(path.join(pdfjs, f))).map((file) => {
    const text = fs.readFileSync(path.join(pdfjs, file), "utf8");
    return { file, text, call: fallbackCall(text) };
  });
  if (!workers.length) throw fail(`${PDFJS_WORKERS[0]} is not there, so how pdf.js calls its decoder fallbacks is not known`);
  const unknown = workers.find((w) => w.call === null);
  if (unknown) throw fail(`${unknown.file} loads the decoder fallbacks in a way this package does not know`);
  if (workers.every((w) => w.call === "none")) return null;
  if (!workers.every((w) => w.call === "imports")) throw fail(`${workers.map((w) => w.file).join(" and ")} do not load the decoder fallbacks alike`);
  const abis = new Map<string, PdfjsAbi>();
  for (const [file, glue] of Object.entries(PDFJS_GLUE)) {
    const found = workers.map((w) => ({ file: w.file, ...glueAbi(w.text, glue) }));
    for (const f of found) if (f.missing.length) throw fail(`${f.file} has no ${f.missing.join(", ")} in the Emscripten glue of ${glue.fn}`);
    const first = found[0]!;
    for (const f of found) if (JSON.stringify(f.abi) !== JSON.stringify(first.abi)) throw fail(`${first.file} and ${f.file} name the exports and imports of ${glue.fn} differently`);
    abis.set(file, first.abi);
  }
  return abis;
}

/** A fallback's source with the host's pdf.js's names written in. */
function withPdfjsAbi(source: string, abi: PdfjsAbi): Buffer {
  const text = fs.readFileSync(source, "utf8");
  if (text.split(ABI_LINE).length !== 2) throw new Error(`${source}: expected one \`${ABI_LINE}\` line`);
  return Buffer.from(text.replace(ABI_LINE, () => `const PDFJS_ABI = ${JSON.stringify(abi)};`));
}

/** The directory of an installed package, looked up from `root` as Node would. */
export function packageDir(name: string, root: string): string | null {
  let dir = path.resolve(root);
  for (;;) {
    const candidate = path.join(dir, "node_modules", name, "package.json");
    if (fs.existsSync(candidate)) return path.dirname(fs.realpathSync(candidate));
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

const versionOf = (dir: string): string => JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")).version;

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

/** The module a package's `exports["."]` (or `main`) names, relative to the package. */
function entryOf(manifest: { exports?: unknown; main?: string }): string | null {
  let e: unknown = manifest.exports;
  if (e && typeof e === "object" && !Array.isArray(e) && "." in e) e = (e as Record<string, unknown>)["."];
  for (let depth = 0; depth < 4 && e && typeof e === "object" && !Array.isArray(e); depth++) {
    const o = e as Record<string, unknown>;
    e = o.import ?? o.browser ?? o.default;
  }
  const entry = typeof e === "string" ? e : manifest.main;
  return entry ? path.posix.normalize(entry) : null;
}

/**
 * An external converter, a package the host installed: what it publishes
 * (`files` of its package.json, a directory whole, without the `.d.ts` and
 * Markdown files; every file but node_modules when it lists none), laid out
 * as it has them under `converters/<name>/<version>/`, with its licence and
 * notices. The viewer loads it from there rather than bundle it; `entry` is
 * the module its `exports["."]` or `main` names. Null when the package is not
 * installed.
 */
function converterAssets(root: string, name: string): { dir: string; entry: string; assets: Asset[] } | null {
  const pkg = packageDir(name, root);
  if (!pkg) return null;
  const manifest = JSON.parse(fs.readFileSync(path.join(pkg, "package.json"), "utf8")) as { version: string; files?: string[]; exports?: unknown; main?: string };
  const entry = entryOf(manifest);
  if (!entry || !fs.existsSync(path.join(pkg, entry))) throw new Error(`${name} has no entry module: its package.json needs "exports" or "main" naming a file that exists`);
  const dir = `converters/${name.replace(/^@/, "").replace(/\//g, "__")}/${manifest.version}/`;
  const listed = manifest.files?.map((f) => path.join(pkg, f)).filter((f) => fs.existsSync(f)) ?? [pkg];
  const files = [
    ...new Set([...listed.flatMap((f) => (fs.statSync(f).isDirectory() ? walk(f) : [f])), ...["LICENSE", "NOTICE"].map((f) => path.join(pkg, f)).filter((f) => fs.existsSync(f)), path.join(pkg, entry)]),
  ].filter((f) => !f.endsWith(".d.ts") && !f.endsWith(".md") && !path.relative(pkg, f).split(path.sep).includes("node_modules"));
  return { dir, entry, assets: files.map((source) => ({ source, path: `${dir}${path.relative(pkg, source).split(path.sep).join("/")}` })) };
}

/**
 * Everything to copy for the packages installed beside `root`, and the
 * manifest describing it. With `externalConverter`, the name of an installed
 * package, its files are copied too and the manifest names its entry
 * (`converters`); none by default (the frame app's own build: its host adds
 * one, see `frameFiles`). A package that is not installed fails the copy.
 */
export function collectAssets(root: string, { externalConverter }: { externalConverter?: string } = {}): { assets: Asset[]; manifest: AssetManifest } {
  const assets: Asset[] = [];
  const manifest: AssetManifest = { dirs: {}, files: {}, all: [] };

  const pdfjs = packageDir("pdfjs-dist", root);
  if (pdfjs) {
    // The layout the PDF engine reads at runtime, from `pdfjs.version`.
    const version = versionOf(pdfjs);
    const dir = pdfjsAssetDir("", version).slice(1);
    const wasmDir = pdfjsWasmDir("", version).slice(1);
    manifest.dirs.pdfjs = dir;
    for (const sub of PDFJS_ASSET_DIRS) {
      const from = path.join(pdfjs, sub);
      if (!fs.existsSync(from)) continue;
      for (const file of walk(from)) {
        const name = path.basename(file);
        // QuickJS is for pdf.js's scripting sandbox, which is never loaded.
        if (name.startsWith("quickjs")) continue;
        if (sub === "wasm" && PDFJS_REPLACED.test(name)) continue;
        const to = sub === "wasm" ? wasmDir : `${dir}${sub}/`;
        assets.push({ source: file, path: `${to}${path.relative(from, file).split(path.sep).join("/")}` });
      }
    }
    const abis = pdfjsAbis(pdfjs, version);
    for (const [name, source] of Object.entries(PDF_DECODER_FILES)) {
      const abi = abis?.get(name);
      assets.push({ source, path: `${wasmDir}${name}`, ...(abi && { bytes: withPdfjsAbi(source, abi) }) });
    }
  }

  if (externalConverter !== undefined) {
    const external = converterAssets(root, externalConverter);
    if (!external) throw new Error(`the external converter ${externalConverter} is not installed beside ${root}`);
    manifest.converters = { [externalConverter]: `${external.dir}${external.entry}` };
    assets.push(...external.assets);
  }

  manifest.all = assets.map((a) => a.path);
  return { assets, manifest };
}

/**
 * Writes `assets` under `out/exav-viewer/`, as the frame app holds them: each
 * with the bytes the copy step gave it, or the file it came from. `written`
 * is told each file (relative to `out`) and its size.
 */
export function writeAssets(out: string, assets: readonly Asset[], written: (asset: Asset, file: string, size: number) => void = () => {}): void {
  for (const a of assets) {
    const file = `exav-viewer/${a.path}`;
    fs.mkdirSync(path.dirname(path.join(out, file)), { recursive: true });
    if (a.bytes) fs.writeFileSync(path.join(out, file), a.bytes);
    else fs.copyFileSync(a.source, path.join(out, file));
    written(a, file, a.bytes?.length ?? fs.statSync(a.source).size);
  }
}

/**
 * The sandboxed frame app's files (`dist/frame/app/`), relative to the
 * directory it is published in. Built with the package, not from the host's
 * node_modules: the frame carries its own engines. No external converter:
 * with `root` and `externalConverter`, the package installed there is added
 * under the frame's `exav-viewer/`, and its manifest names it. With
 * `formats`, only the files of the engines that open them (and those they
 * need), and a page that says which formats it opens: the frame then opens
 * no other.
 */
export function frameFiles(root?: string, externalConverter?: string, formats?: readonly BuiltinFormat[]): Asset[] {
  const dir = own(path.join("dist", "frame", "app"));
  if (!fs.existsSync(dir)) throw new Error(`${dir} is missing: the package was built without its frame app`);
  let files: Asset[] = walk(dir).map((source) => ({ source, path: path.relative(dir, source).split(path.sep).join("/") }));
  const manifest = files.find((f) => f.path === "exav-viewer/manifest.json");
  if (formats !== undefined) {
    // Only the engines of these formats. The page lists the formats it then
    // opens, the notices the packages that are left, and the manifest the
    // files that are.
    const listing = own(path.join("dist", "frame", "files.json"));
    if (!fs.existsSync(listing)) throw new Error(`${listing} is missing: the package was built without it`);
    const subset = frameSubset(JSON.parse(fs.readFileSync(listing, "utf8")) as FrameFilesManifest, checkFrameFormats(formats), externalConverter !== undefined);
    files = files.filter((f) => subset.files.has(f.path));
    for (const f of files) {
      if (f.path === "index.html") f.bytes = Buffer.from(pageFor(fs.readFileSync(f.source, "utf8"), subset.formats));
      else if (f.path === "licenses/README.txt") f.bytes = Buffer.from(subset.readme);
      else if (f === manifest) {
        const m = JSON.parse(fs.readFileSync(f.source, "utf8")) as AssetManifest;
        const kept = m.all.filter((p) => subset.files.has(`exav-viewer/${p}`));
        const dirs = Object.fromEntries(Object.entries(m.dirs).filter(([, d]) => kept.some((p) => p.startsWith(d))));
        f.bytes = Buffer.from(JSON.stringify({ ...m, dirs, all: kept }));
      }
    }
  }
  if (root === undefined || externalConverter === undefined) return files;
  const external = converterAssets(root, externalConverter);
  if (!external) throw new Error(`the external converter ${externalConverter} is not installed beside ${root}`);
  const kept = files.find((f) => f.path === "exav-viewer/manifest.json");
  if (!kept) throw new Error("the frame app has no exav-viewer/manifest.json");
  const m = JSON.parse((kept.bytes ?? fs.readFileSync(kept.source)).toString("utf8")) as AssetManifest;
  const merged: AssetManifest = {
    ...m,
    converters: { ...m.converters, [externalConverter]: `${external.dir}${external.entry}` },
    all: [...m.all, ...external.assets.map((a) => a.path)],
  };
  kept.bytes = Buffer.from(JSON.stringify(merged));
  return [...files, ...external.assets.map((a) => ({ ...a, path: `exav-viewer/${a.path}` }))];
}

/**
 * A frame file's bytes as published. With `origin` (the frame's own, for
 * WebKit) or `origins` (what it may show or fetch besides; see `frameCsp`),
 * the page's meta policy names them.
 */
export function frameFileBytes(asset: Asset, origin?: string, origins: FrameOrigins = {}): Buffer {
  const bytes = asset.bytes ?? fs.readFileSync(asset.source);
  if (asset.path !== "index.html" || (!origin && !origins.media?.length && !origins.connect?.length)) return bytes;
  const html = bytes.toString("utf8");
  const meta = `content="${FRAME_CSP}"`;
  if (!html.includes(meta)) throw new Error("the frame's index.html does not carry the policy this package expects");
  return Buffer.from(html.replace(meta, `content="${frameCsp(origin, origins)}"`));
}

const TYPES: Record<string, string> = {
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
  ".pfb": "application/octet-stream",
  ".ttf": "font/ttf",
  ".woff2": "font/woff2",
  ".bcmap": "application/octet-stream",
  ".icc": "application/vnd.iccprofile",
  ".html": "text/html; charset=utf-8",
  ".css": "text/css",
  ".txt": "text/plain; charset=utf-8",
};

export function contentType(file: string): string {
  return TYPES[path.extname(file).toLowerCase()] ?? "application/octet-stream";
}
