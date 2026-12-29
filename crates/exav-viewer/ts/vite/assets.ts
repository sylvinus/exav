/**
 * The files a host publishes beside its bundle, which no bundler can follow
 * from an import: an external converter, collected from the host's own
 * node_modules and laid out under `converters/<name>/<version>/` so
 * `assetBase` can be served immutable, and the sandboxed frame app.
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
import { checkFrameFormats, frameSubset, pageFor, type FrameFilesManifest } from "./subset.js";

// The package's root, from dist/vite/ (or ts/vite/).
const own = (file: string) => path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", file);

export interface Asset {
  /** Absolute path of the file to copy. */
  source: string;
  /** Where it goes, relative to `assetBase`. */
  path: string;
  /** Its bytes, when they are not the source's as they are. */
  bytes?: Buffer;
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
 * Everything to copy from the packages installed beside `root`, and the
 * manifest describing it: with `externalConverter`, the name of an installed
 * package, its files, the manifest naming its entry (`converters`). Without
 * it, nothing. A package that is not installed fails the copy.
 */
export function collectAssets(root: string, { externalConverter }: { externalConverter?: string } = {}): { assets: Asset[]; manifest: AssetManifest } {
  const assets: Asset[] = [];
  const manifest: AssetManifest = { dirs: {}, files: {}, all: [] };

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
 * The sandboxed frame app's files (`dist/frame/app/`, and the modules and
 * fonts it shares with the rest of the package), relative to the directory it
 * is published in. Built with the package, not from the host's node_modules. No external converter:
 * with `root` and `externalConverter`, the package installed there is added
 * under the frame's `exav-viewer/`, and its manifest names it. With
 * `formats`, only the files of the engines that open them (and those they
 * need), and a page that says which formats it opens: the frame then opens
 * no other.
 */
export function frameFiles(root?: string, externalConverter?: string, formats?: readonly BuiltinFormat[]): Asset[] {
  const dir = own(path.join("dist", "frame", "app"));
  if (!fs.existsSync(dir)) throw new Error(`${dir} is missing: the package was built without its frame app`);
  const listing = own(path.join("dist", "frame", "files.json"));
  if (!fs.existsSync(listing)) throw new Error(`${listing} is missing: the package was built without it`);
  const built = JSON.parse(fs.readFileSync(listing, "utf8")) as FrameFilesManifest;
  let files: Asset[] = [
    ...walk(dir).map((source) => ({ source, path: path.relative(dir, source).split(path.sep).join("/") })),
    ...Object.entries(built.shared).map(([to, from]) => ({ source: own(from), path: to })),
  ];
  if (formats !== undefined) {
    // Only the engines of these formats. The page lists the formats it then
    // opens, the notices the packages that are left, and the manifest the files
    // that are.
    const subset = frameSubset(built, checkFrameFormats(formats), externalConverter !== undefined);
    files = files.filter((f) => subset.files.has(f.path));
    for (const f of files) {
      if (f.path === "index.html") f.bytes = Buffer.from(pageFor(fs.readFileSync(f.source, "utf8"), subset.formats));
      else if (f.path === "licenses/README.txt") f.bytes = Buffer.from(subset.readme);
      else if (f.path === "exav-viewer/manifest.json") {
        const m = JSON.parse(fs.readFileSync(f.source, "utf8")) as AssetManifest;
        f.bytes = Buffer.from(JSON.stringify({ ...m, all: m.all.filter((p) => subset.files.has(`exav-viewer/${p}`)) }));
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
  ".html": "text/html; charset=utf-8",
  ".css": "text/css",
  ".txt": "text/plain; charset=utf-8",
};

export function contentType(file: string): string {
  return TYPES[path.extname(file).toLowerCase()] ?? "application/octet-stream";
}
