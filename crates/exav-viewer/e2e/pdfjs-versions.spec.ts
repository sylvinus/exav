// The PDF images pdf.js decodes with C and C++ (JPEG 2000, JBIG2, CCITT fax),
// drawn with this package's decoders in their place, under the oldest and the
// newest pdf.js of the peer range: the package as npm ships it, installed
// into a fresh project beside that pdfjs-dist, built by Vite with
// `@exav/viewer/vite`. pdf.js 6.5 calls the decoder fallbacks differently from
// 6.4 (the imports of its Emscripten glue, not nothing); the page of each
// case is compared with the one pdf.js draws with its own decoders, served
// where it looks for them. The PDFs: e2e/fixtures/pdf-images/ (make.py and
// make-layouts.py there). The demo's and the frame's pdf.js is the oldest
// (pdf-decoders.spec.ts, frame.spec.ts).
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { expect, test, type Locator, type Page } from "@playwright/test";
import { build } from "vite";

import { decodePng, difference, type Pixels } from "./pixels.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = path.join(root, "e2e", "fixtures", "pdf-images");
const DECODER = /\/wasm-[0-9a-f]{10}\/(openjpeg|jbig2)\.wasm$/;
const FALLBACK = /\/wasm-[0-9a-f]{10}\/(openjpeg|jbig2)_nowasm_fallback\.js$/;

/** What both versions draw, one of each decoder at least. */
const COMMON = ["ccitt-g4.pdf", "ccitt-g3-2d.pdf", "jbig2-generic.pdf", "jbig2-symbol.pdf", "jpx-rgb.pdf", "jpx-palette.pdf"];
/** What 6.5's OpenJPEG decodes and 6.4's gives no pixels for (make-layouts.py). */
const LAYOUTS = JSON.parse(fs.readFileSync(path.join(FIXTURES, "cases-layouts.json"), "utf8")).map((c: { pdf: string }) => c.pdf) as string[];

const VERSIONS = [
  { name: "the oldest", pdfjs: "pdfjs-dist", pdfs: COMMON },
  { name: "the newest", pdfjs: "pdfjs-dist-6.5", pdfs: [...COMMON, ...LAYOUTS] },
];

const TYPES: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm", ".css": "text/css", ".json": "application/json", ".pdf": "application/pdf" };

let tarball: { dir: string; file: string } | null = null;

/** The package as `npm pack` makes it, once. */
function pack() {
  if (!tarball) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exav-viewer-pack-"));
    const file = execFileSync("npm", ["pack", "--ignore-scripts", "--silent", "--pack-destination", dir], { cwd: root, encoding: "utf8" }).trim().split("\n").pop()!;
    tarball = { dir, file: path.join(dir, file) };
  }
  return tarball;
}

/**
 * A project with the package and the pdfjs-dist installed as `pdfjs` in the
 * tests' own node_modules, a page that opens a PDF given in its address, and
 * its build, served.
 */
async function host(pdfjs: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exav-viewer-host-"));
  const pdfjsDir = fs.realpathSync(path.join(root, "node_modules", pdfjs));
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "host", private: true, type: "module", dependencies: { "@exav/viewer": `file:${pack().file}`, "pdfjs-dist": `file:${pdfjsDir}` } }));
  // Both are local: nothing is fetched.
  execFileSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--offline"], { cwd: dir, stdio: "ignore" });
  fs.writeFileSync(path.join(dir, "index.html"), `<!doctype html><div id="host" style="width:900px;height:700px;position:relative"></div><script type="module" src="/main.ts"></script>`);
  fs.writeFileSync(
    path.join(dir, "main.ts"),
    `import "@exav/viewer/styles.css";
import { createViewer } from "@exav/viewer";
import { pdf } from "@exav/viewer/pdf";
const name = new URLSearchParams(location.search).get("file")!;
const viewer = createViewer({ plugins: [pdf()] });
const session = viewer.mount(document.getElementById("host")!, { id: name, name, source: { url: "./" + name } });
session.status.subscribe((s) => (document.body.dataset.phase = s.phase));
`,
  );
  const { exavViewer } = await import(pathToFileURL(path.join(dir, "node_modules", "@exav", "viewer", "dist", "vite", "index.js")).href);
  await build({ root: dir, configFile: false, logLevel: "silent", plugins: [exavViewer()], build: { outDir: "dist", target: "es2022" } });
  const out = path.join(dir, "dist");
  const server = http.createServer((req, res) => {
    const name = decodeURIComponent((req.url ?? "/").split("?")[0]!).replace(/^\/$/, "/index.html");
    // The build's files, and the PDFs beside them.
    const file = [path.join(out, name), path.join(FIXTURES, path.basename(name))].find((f) => (f.startsWith(out + path.sep) || path.dirname(f) === FIXTURES) && fs.existsSync(f) && fs.statSync(f).isFile());
    if (!file) {
      res.statusCode = 404;
      res.end();
      return;
    }
    const bytes = fs.readFileSync(file);
    res.setHeader("Content-Type", TYPES[path.extname(file)] ?? "application/octet-stream");
    res.setHeader("Accept-Ranges", "bytes");
    const range = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range ?? "");
    if (range) {
      const from = Number(range[1]);
      const to = Math.min(range[2] ? Number(range[2]) : bytes.length - 1, bytes.length - 1);
      res.statusCode = 206;
      res.setHeader("Content-Range", `bytes ${from}-${to}/${bytes.length}`);
      res.end(bytes.subarray(from, to + 1));
    } else res.end(bytes);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    base: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`,
    pdfjsWasm: path.join(pdfjsDir, "wasm"),
    version: JSON.parse(fs.readFileSync(path.join(pdfjsDir, "package.json"), "utf8")).version as string,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

async function shot(target: Locator): Promise<Pixels> {
  return decodePng(await target.screenshot({ animations: "disabled" }));
}

async function settled(target: Locator): Promise<Pixels> {
  let last = await shot(target);
  for (let i = 0; i < 20; i++) {
    await target.page().waitForTimeout(150);
    const next = await shot(target);
    if (difference(last, next) === 0) return next;
    last = next;
  }
  return last;
}

/** The PDF's first page as the host draws it; with `own`, pdf.js is given its own decoders where the host serves empty ones. */
async function draw(page: Page, h: { base: string; pdfjsWasm: string }, pdf: string, own: boolean) {
  const requests: string[] = [];
  const warnings: string[] = [];
  page.on("request", (r) => requests.push(r.url()));
  page.on("console", (m) => m.type() === "warning" && warnings.push(m.text()));
  let served = 0;
  if (own) {
    await page.route(DECODER, (route) => {
      served++;
      const file = path.basename(new URL(route.request().url()).pathname);
      return route.fulfill({ body: fs.readFileSync(path.join(h.pdfjsWasm, file)), contentType: "application/wasm" });
    });
  }
  await page.goto(`${h.base}?file=${pdf}`);
  await expect(page.locator("body")).toHaveAttribute("data-phase", "ready");
  const pixels = await settled(page.locator("#host .exav-viewer-pdf-page").first());
  return { pixels, requests, served, warnings };
}

const isBlank = (p: Pixels) => p.data.every((v, i) => i % 4 === 3 || v === p.data[0]);

test.afterAll(() => {
  if (tarball) fs.rmSync(tarball.dir, { recursive: true, force: true });
  tarball = null;
});

for (const v of VERSIONS) {
  test.describe(`pdf.js, ${v.name} of the peer range`, () => {
    let h: Awaited<ReturnType<typeof host>>;
    test.beforeAll(async () => {
      test.setTimeout(240_000);
      h = await host(v.pdfjs);
    });
    test.afterAll(async () => {
      await h?.close();
    });

    for (const pdf of v.pdfs) {
      test(`${pdf} is drawn as pdf.js's own decoder draws it`, async ({ page, context, browserName }) => {
        const ours = await draw(page, h, pdf, false);
        // pdf.js tried the .wasm it was given, then imported this package's
        // module in its place; neither failed to initialize.
        expect(ours.requests.filter((u) => DECODER.test(u)).length).toBe(1);
        // Playwright's Firefox does not report the `import()` of a worker.
        if (browserName !== "firefox") expect(ours.requests.filter((u) => FALLBACK.test(u)).length).toBe(1);
        expect(ours.warnings.filter((w) => /failed to initialize|#getJsInstance|#getJsModule/.test(w)), `pdf.js ${h.version}`).toEqual([]);
        // WebKit does not compile the relaxed SIMD of pdf.js's own OpenJPEG,
        // so it has no picture of its own to compare with: ours must draw one.
        if (browserName === "webkit" && /^jpx-/.test(pdf)) {
          expect(isBlank(ours.pixels)).toBe(false);
          return;
        }

        const other = await context.newPage();
        const theirs = await draw(other, h, pdf, true);
        // pdf.js instantiated its own module, and did not fall back.
        expect(theirs.served).toBe(1);
        expect(theirs.requests.filter((u) => FALLBACK.test(u))).toEqual([]);
        await other.close();

        // A picture, not a blank page.
        expect(isBlank(theirs.pixels)).toBe(false);
        expect(difference(ours.pixels, theirs.pixels)).toBe(0);
      });
    }
  });
}
