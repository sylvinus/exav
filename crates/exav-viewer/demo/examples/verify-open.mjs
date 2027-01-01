#!/usr/bin/env node
// Checks that the viewer's own engines read every example, in Node, without a browser:
//
//     node demo/examples/verify-open.mjs [name-fragment ...]
//
// For each example (from demo/public/examples/ after `npm run demo:examples`, else
// the committed files/), it asks the viewer's detection (dist/core, from `npm run
// build`) which format claims it, and then reads it with the engine for that
// format: the wasm decoders and converters of wasm/ (`npm run build:wasm`),
// and @exav/unpack-wasm for archives. A file of the `unsupported`
// group must fail; any other must open. Exit 1 on a surprise.
//
// What it does not check: that the picture drawn is right (it counts what the
// engine returns), and the browser-only formats (the browser draws PNG, JPEG,
// GIF, WebP and SVG; its media players play audio and video): those are checked
// by their signature.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkg = path.join(here, "..", "..");
const only = process.argv.slice(2);
const { examples } = JSON.parse(fs.readFileSync(path.join(here, "examples.json"), "utf8"));

const wasm = (name) => path.join(pkg, "wasm", name);
const need = (p) => {
  if (!fs.existsSync(p)) throw new Error(`${path.relative(pkg, p)} is missing: run npm run build:wasm and npm run build first`);
  return p;
};
// Another `tag`, another instance of the module.
const load = async (name, tag = "") => {
  const mod = await import(`${pathToFileURL(need(wasm(`exav_viewer_${name}.js`))).href}?${encodeURIComponent(tag)}`);
  mod.initSync({ module: fs.readFileSync(wasm(`exav_viewer_${name}_bg.wasm`)) });
  return mod;
};
const cache = {};
const engine = async (name) => (cache[name] ??= await load(name));

const formats = await import(pathToFileURL(need(path.join(pkg, "dist", "core", "formats.js"))).href);
const { createDetector } = await import(pathToFileURL(path.join(pkg, "dist", "core", "detect.js")).href);
const merge = (a, b) => ({ ...a, types: [...(a.types ?? []), ...(b.types ?? [])], extensions: [...(a.extensions ?? []), ...(b.extensions ?? [])], extensionOverrides: [...(a.extensionOverrides ?? []), ...(b.extensionOverrides ?? [])] });
const detector = createDetector(formats.BUILTIN_ORDER.map((id) => ({ id, match: id === "image" ? merge(formats.MATCHERS.image, formats.WASM_IMAGES) : formats.MATCHERS[id] })));

let unpack;
const archive = async () => {
  if (!unpack) {
    const dir = path.join(pkg, "..", "exav-unpack-wasm", "pkg");
    unpack = await import(pathToFileURL(need(path.join(dir, "exav_unpack_wasm.js"))).href);
    unpack.initSync({ module: fs.readFileSync(path.join(dir, "exav_unpack_wasm_bg.wasm")) });
  }
  return unpack;
};

const ext = (name) => path.extname(name).slice(1).toLowerCase();
const GB = 1 << 30;

/** One check per detected format: returns a short description, or throws. */
const READ = {
  async image(name, bytes) {
    const e = ext(name);
    if (["png", "jpg", "jpeg", "gif", "webp"].includes(e)) {
      const type = (await engine("sniff")).contentType(bytes.subarray(0, 65536), bytes.length);
      if (!type.startsWith("image/")) throw new Error(`detected as "${type}"`);
      return `browser draws it (${type})`;
    }
    if (e === "svg") {
      if (!/<svg[\s>]/.test(new TextDecoder().decode(bytes.subarray(0, 4096)))) throw new Error("no <svg> element at the start");
      return "browser draws it (SVG)";
    }
    const m = await engine("image");
    const d = m.decodeImage(bytes, 1 << 29);
    const px = d.takeRgba();
    let sum = 0;
    for (let i = 0; i < px.length; i += 4) sum += px[i] + px[i + 1] + px[i + 2];
    if (px.length === 0 || sum === 0) throw new Error("decoded to nothing, or all black");
    return `${m.imageFormat(bytes.subarray(0, 512)) ?? "?"} ${d.width}x${d.height}`;
  },
  async dwg(name, bytes) {
    const m = await engine("dwg");
    const doc = m.parseDrawing(bytes, GB / 2, Infinity);
    const layouts = JSON.parse(doc.layoutsJson());
    let best = 0;
    for (const l of layouts) {
      const d = doc.tessellate(l.name, new Uint8Array([255, 255, 255]), 50_000_000);
      best = Math.max(best, d.opaqueStrokes() + d.opaqueFills());
    }
    if (!best) throw new Error("nothing drawn");
    return `${layouts.length} layout(s), ${best} strokes and fills`;
  },
  async model(name, bytes, id) {
    const m = await engine("model");
    const max = 20_000_000;
    // 0: no limit on the points, the parts and the textures.
    const model = {
      stl: () => m.parseStl(bytes, max),
      obj: () => m.parseObj(bytes, max, 0, 0, 0, [], new Uint8Array(), new Uint32Array()),
      ply: () => m.parsePly(bytes, max, 0),
      gltf: () => m.parseGltf(bytes, max, 0, 0, 0),
      ifc: () => m.parseIfc(bytes, max),
      step: () => m.parseStep(bytes, max, 0),
    }[id]();
    const meta = JSON.parse(model.metaJson());
    const tris = meta.batches.reduce((n, b) => n + b.indices / 3, 0);
    const points = model.takePoints().length / 3;
    if (!tris && !points) throw new Error("no triangles and no points");
    return `${tris ? `${tris} triangles` : `${points} points`}, ${meta.elements.length} element(s)`;
  },
  async dicom(name, bytes) {
    const file = (await engine("dicom")).openDicom(bytes, 0, 0, 0, 0);
    const picture = file.render(0);
    if (!picture.rgba.some((v, i) => i % 4 !== 3 && v)) throw new Error("the first frame is all black");
    return `first frame ${picture.width}x${picture.height}`;
  },
  async ooxml(name, bytes, id) {
    const a = (await archive()).Archive.open(bytes);
    const names = a.list().map((e) => e.name);
    const part = { docx: "word/document.xml", xlsx: "xl/workbook.xml", pptx: "ppt/presentation.xml" }[id];
    if (!names.includes(part)) throw new Error(`no ${part}`);
    return `${names.length} parts`;
  },
  async docs(name, bytes) {
    const c = (await engine("docs")).convertDocs(bytes, ext(name), 1e6, GB);
    return `${c.paragraphs} paragraphs, ${c.takeDocx().length} bytes of DOCX`;
  },
  async sheets(name, bytes) {
    const c = (await engine("sheets")).convertSheets(bytes, ext(name), 1e7, GB);
    return `${c.takeXlsx().length} bytes of XLSX`;
  },
  async slides(name, bytes) {
    const c = (await engine("slides")).convertSlides(bytes, ext(name), 1e6, GB, Infinity);
    return `${c.slides} slide(s)`;
  },
  async pdf(name, bytes) {
    // An instance opens one document.
    const m = await load("pdf", name);
    // A copy: the module takes the bytes.
    const { pages } = JSON.parse(m.open(new Uint8Array(bytes)));
    const outline = JSON.parse(m.outline(16, 10_000)).entries.length;
    const links = JSON.parse(m.links(0)).links.length;
    const notes = JSON.parse(m.notes(0)).notes.length;
    return `${pages} page(s), ${outline} outline entries, ${links} links and ${notes} notes on page 1`;
  },
  async text(name, bytes) {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (["json", "geojson"].includes(ext(name))) JSON.parse(text);
    if (["md", "markdown"].includes(ext(name))) {
      const doc = JSON.parse((await engine("text")).parseMarkdown(text));
      return `markdown, ${JSON.stringify(doc).length} bytes of tree`;
    }
    return `${text.split("\n").length} lines`;
  },
  async csv(name, bytes) {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const lines = text.split(/\r?\n/).filter(Boolean);
    if (lines.length < 2) throw new Error("fewer than two rows");
    return `${lines.length} lines`;
  },
  async archive(name, bytes) {
    const a = (await archive()).Archive.open(bytes);
    const list = a.list();
    if (!list.length) throw new Error("no members");
    return `${a.format()}, ${list.length} member(s)${list.some((m) => m.encrypted) ? ", encrypted" : ""}`;
  },
  async media(name, bytes) {
    // The browser's players decode them, and no detection of exav's names them: here only that
    // the head is a media container's, or an MP3 frame's.
    const text = (at, s) => [...s].every((c, i) => bytes[at + i] === c.charCodeAt(0));
    const container =
      (text(4, "ftyp") && "ISO base media") ||
      (bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3 && "Matroska or WebM") ||
      (text(0, "ID3") && "MP3 with tags") ||
      (text(0, "fLaC") && "FLAC") ||
      (text(0, "OggS") && "Ogg") ||
      (text(0, "RIFF") && text(8, "WAVE") && "WAVE") ||
      (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0 && "MP3 frames");
    if (!container) throw new Error("the head is no media container's");
    return `plays in the browser (${container})`;
  },
};

const ROUTE = {
  image: READ.image, dwg: READ.dwg, dxf: READ.dwg, ifc: (n, b) => READ.model(n, b, "ifc"), stl: (n, b) => READ.model(n, b, "stl"), obj: (n, b) => READ.model(n, b, "obj"),
  ply: (n, b) => READ.model(n, b, "ply"), gltf: (n, b) => READ.model(n, b, "gltf"), docx: (n, b) => READ.ooxml(n, b, "docx"), xlsx: (n, b) => READ.ooxml(n, b, "xlsx"),
  pptx: (n, b) => READ.ooxml(n, b, "pptx"), rtf: READ.docs, doc: READ.docs, odt: READ.docs, xls: READ.sheets, ods: READ.sheets, numbers: READ.sheets,
  ppt: READ.slides, odp: READ.slides, keynote: READ.slides, odg: READ.slides, visio: READ.slides, pdf: READ.pdf, text: READ.text, csv: READ.csv,
  archive: READ.archive, video: READ.media, audio: READ.media, step: (n, b) => READ.model(n, b, "step"), dicom: READ.dicom,
};

let surprises = 0;
let count = 0;
for (const e of examples) {
  if (only.length && !only.some((o) => e.file.includes(o))) continue;
  const served = path.join(pkg, "demo", "public", "examples", e.file);
  const file = fs.existsSync(served) ? served : e.path ? path.join(here, "files", e.path) : null;
  if (!file || !fs.existsSync(file)) {
    console.log(`skip ${e.file}: not downloaded`);
    continue;
  }
  count++;
  const bytes = new Uint8Array(fs.readFileSync(file));
  // As the demo does it: a file given by its address has a name and no type.
  const id = detector.detect({ type: "", name: e.file, path: e.file });
  const expectFail = e.group === "unsupported";
  let result;
  try {
    if (!id) throw new Error("no plugin claims it");
    if (["pages", "coreldraw", "publisher", "pagemaker", "freehand", "quarkxpress", "zonerdraw", "wpg"].includes(id)) throw new Error(`${id} needs an external converter`);
    if (!ROUTE[id]) throw new Error(`no check for ${id}`);
    result = { ok: true, text: `${id}: ${await ROUTE[id](e.file, bytes)}` };
  } catch (err) {
    result = { ok: false, text: `${id ?? "none"}: ${String(err.message ?? err).slice(0, 120)}` };
  }
  // The ODG converter is newer than some builds of wasm/: say so rather than fail.
  if (!result.ok && id === "odg" && /unsupported/.test(result.text) && !expectFail) {
    console.log(`warn ${e.file.padEnd(44)} ${result.text} (wasm/ may predate ODG: run npm run build:wasm)`);
    continue;
  }
  const fine = result.ok !== expectFail;
  if (!fine) surprises++;
  console.log(`${fine ? "ok  " : "FAIL"} ${e.file.padEnd(44)} ${expectFail ? "(unsupported on purpose) " : ""}${result.text}`);
}
console.log(`${count} examples read, ${surprises} surprise${surprises === 1 ? "" : "s"}`);
process.exit(surprises ? 1 : 0);
