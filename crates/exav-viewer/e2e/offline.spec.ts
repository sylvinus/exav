// After `prefetch` of its format alone, a file opens with the server gone:
// each built-in format, in the page and in the sandboxed frame. A format that
// loads what its `prefetch` does not list fails here, and one without a file
// in FILES does not compile. The browser's HTTP cache is what holds what was
// fetched, so the demo is served here as a deployment that may keep it would
// serve it.
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test as base, type FrameLocator, type Locator, type Page } from "@playwright/test";

import { BUILTIN_ORDER } from "../dist/core/formats.js";
import type { BuiltinFormat } from "../dist/core/types.js";
import { pdfOfObjects } from "./pdf-make.js";
import { sample } from "./samples.js";
import { skipWithoutWebGL } from "./webgl.js";

// Playwright's contexts are private sessions, where WebKit keeps no HTTP cache
// and Chromium no file as large as Word's module: each test has a profile of
// its own, removed after it.
const test = base.extend({
  context: async ({ playwright, browserName, headless, launchOptions, contextOptions, viewport }, use, testInfo) => {
    const profile = testInfo.outputPath("profile");
    const own = await playwright[browserName].launchPersistentContext(profile, { ...launchOptions, ...contextOptions, headless, viewport });
    await use(own);
    await own.close();
    fs.rmSync(profile, { recursive: true, force: true });
  },
});

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DIST = path.join(HERE, "..", "demo", "dist");

/**
 * A Russian word in an Arial the file does not hold: the substitutes built into
 * the module have no Cyrillic, so one of the package's Latin fonts is drawn
 * with. Its ToUnicode gives the characters back.
 */
const WORD = "Привет";
const hex = (n: number) => n.toString(16).padStart(4, "0");
const stream = (body: string) => `<< /Length ${body.length} >>\nstream\n${body}\nendstream`;
const RUSSIAN = pdfOfObjects([
  "<< /Type /Catalog /Pages 2 0 R >>",
  "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Resources << /Font << /F 5 0 R >> >> /Contents 4 0 R >>",
  stream(`BT /F 60 Tf 20 200 Td <${[...WORD].map((_, i) => hex(i + 1)).join("")}> Tj ET`),
  "<< /Type /Font /Subtype /Type0 /BaseFont /Arial /Encoding /Identity-H /ToUnicode 6 0 R /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Arial " +
    "/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 600 /FontDescriptor << /Type /FontDescriptor /FontName /Arial /Flags 32 >> >>] >>",
  stream(`/CIDInit /ProcSet findresource begin 12 dict begin begincmap
1 begincodespacerange <0000> <ffff> endcodespacerange
${WORD.length} beginbfchar
${[...WORD].map((c, i) => `<${hex(i + 1)}> <${hex(c.codePointAt(0)!)}>`).join("\n")}
endbfchar endcmap end end`),
]);

interface Opened {
  name: string;
  data: () => Buffer;
  /** Query parameters of the demo. */
  params?: Record<string, string>;
  /** What to see or do once the file is shown. */
  then?: (page: Page, root: Locator | FrameLocator) => Promise<void>;
}

const made = (name: string): Opened => ({ name, data: () => sample(name) });
/** A file of the demo's sidebar (`npm run demo:build` downloads some). */
const listed = (name: string): Opened => ({ name, data: () => fs.readFileSync(path.join(DIST, "examples", name)) });
/** By an external converter, which takes anything and answers a PDF. */
const external = (name: string): Opened => ({
  name,
  data: () => Buffer.from("anything"),
  params: { converter: "external", externalConverter: "/e2e/fake-converter.js" },
  then: (_, root) => expect(root.locator(".exav-viewer-pdf-text span", { hasText: "fake converter:" })).toBeVisible(),
});

const russian: Opened = {
  name: "russian.pdf",
  data: () => RUSSIAN,
  async then(page, root) {
    await expect(root.locator(".exav-viewer-pdf-text span", { hasText: WORD })).toBeVisible();
    // The host page shows the warnings, for the frame too.
    await expect(page.locator(".demo-frame").getByText("dans une police absente")).toHaveCount(0);
    // Drawn with the package's font: the page holds ink.
    await expect
      .poll(() =>
        root
          .locator(".exav-viewer-pdf-bitmap")
          .first()
          .evaluate((c: HTMLCanvasElement) => {
            if (!c.width) return 0;
            const data = c.getContext("2d")!.getImageData(0, 0, c.width, c.height).data;
            let dark = 0;
            for (let i = 0; i < data.length; i += 4) if (data[i]! < 128) dark += 1;
            return dark;
          }),
      )
      .toBeGreaterThan(50);
  },
};

const FILES: Record<BuiltinFormat, readonly [Opened, ...Opened[]]> = {
  pdf: [russian],
  // One the browser decodes, and one the viewer does.
  image: [made("landscape.png"), made("landscape.tif")],
  dwg: [made("plan.dwg")],
  // Its text is drawn with the package's fonts of each family.
  dxf: [listed("text-styles.dxf")],
  video: [listed("testcard.webm")],
  audio: [made("chime.wav")],
  ifc: [made("house.ifc")],
  step: [made("bracket.step")],
  stl: [made("house.stl")],
  obj: [made("house.obj")],
  ply: [made("house.ply")],
  gltf: [made("house.glb")],
  "3mf": [made("colors.3mf")],
  invoice: [
    {
      ...made("studio-supplies.xml"),
      // Its XML is drawn by the text viewer.
      async then(_, root) {
        await root.getByRole("button", { name: "Afficher le XML" }).click();
        await expect(root.locator(".exav-viewer-invoice-xml")).toContainText("Invoice");
      },
    },
  ],
  dicom: [made("phantom-ct.dcm")],
  docx: [made("notes.docx")],
  xlsx: [made("book.xlsx")],
  pptx: [made("talk.pptx")],
  csv: [made("quote.csv")],
  rtf: [listed("handbook.rtf")],
  // With the package's own converter, and with an external one.
  doc: [listed("handbook.doc"), external("letter.doc")],
  odt: [listed("handbook.odt")],
  pages: [external("letter.pages")],
  ppt: [listed("deck.ppt")],
  odp: [listed("deck.odp")],
  keynote: [listed("tika-keynote2013.key")],
  xls: [listed("workbook.xls")],
  ods: [listed("workbook.ods")],
  numbers: [listed("numbers-formulas.numbers")],
  odg: [listed("diagram.odg")],
  visio: [listed("vsdx-house.vsdx")],
  coreldraw: [external("a.cdr")],
  publisher: [external("a.pub")],
  pagemaker: [external("a.pmd")],
  freehand: [external("a.fh9")],
  quarkxpress: [external("a.qxd")],
  zonerdraw: [external("a.zmf")],
  wpg: [external("a.wpg")],
  text: [made("notes.txt")],
  // A ZIP, which the frame reads by ranges, and what is read from its start.
  archive: [made("delivery.zip"), listed("sample.tar.gz")],
};

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".css": "text/css",
  ".json": "application/json",
  ".wasm": "application/wasm",
  ".woff2": "font/woff2",
};

let server: http.Server;
let origin: string;
/**
 * What was asked of the server once it went down; null while it answers. The
 * browser's own offline mode is not used: it would keep what is asked from
 * being seen here, and it does not reach every worker of a sandboxed frame.
 */
let missed: string[] | null;

/** What the external converter is served as, beside the built demo. */
function fixture(asked: string): Buffer | null {
  if (asked === "/e2e/fake-converter.js") return fs.readFileSync(path.join(HERE, "fixtures", "fake-converter.js"));
  return /^\/e2e\/fake-data-\w+\.bin$/.test(asked) ? Buffer.from("data") : null;
}

test.beforeEach(() => void (missed = null));

test.beforeAll(async () => {
  server = http.createServer((request, response) => {
    const asked = decodeURIComponent(new URL(request.url!, "http://x").pathname);
    // Asked by WebKit itself while media plays.
    if (asked === "/favicon.ico") return void response.writeHead(404).end();
    if (missed) {
      missed.push(asked);
      return void request.socket.destroy();
    }
    const file = path.join(DIST, asked.endsWith("/") ? `${asked}index.html` : asked);
    const body = fixture(asked) ?? (file.startsWith(DIST + path.sep) && fs.existsSync(file) ? fs.readFileSync(file) : null);
    if (!body) return void response.writeHead(404).end();
    response.writeHead(200, {
      "Content-Type": TYPES[path.extname(file)] ?? "application/octet-stream",
      "Cache-Control": "public, max-age=31536000, immutable",
      // The sandboxed frame's origin is opaque: its own files are another origin's to it.
      "Access-Control-Allow-Origin": "*",
    });
    response.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

test.afterAll(() => void server.close());

test("every built-in format has a file here", () => {
  expect(Object.keys(FILES).sort()).toEqual([...BUILTIN_ORDER].sort());
});

for (const mode of ["page", "sandbox"] as const) {
  for (const [format, files] of Object.entries(FILES)) {
    for (const { name, data, params, then } of files) {
      test(`${mode}: ${format}, ${name}`, async ({ page, browserName }) => {
        // WebKit does not answer a sandboxed frame's `fetch` from its cache.
        test.skip(browserName === "webkit" && mode === "sandbox", "nothing to hold the frame's files");
        test.setTimeout(120_000);
        await skipWithoutWebGL(page, name);
        const buffer = data();
        // Not in English, whose words are the only ones built in.
        await page.goto(`${origin}/?${new URLSearchParams({ lang: "fr", ...params, ...(mode === "page" && { mode }) })}`);
        await page.waitForFunction(() => "exavPrefetch" in window);
        await page.evaluate((id) => (window as unknown as { exavPrefetch(formats: string[]): Promise<void> }).exavPrefetch([id]), format);
        // Nothing of the prefetch stays.
        await expect(page.locator("iframe")).toHaveCount(0);

        missed = [];
        await page.getByTestId("file-input").setInputFiles([{ name, mimeType: "", buffer }]);
        const body = page.locator(".demo-frame .exav-viewer-body");
        await expect(body).toHaveAttribute("data-phase", /^(ready|error)$/, { timeout: 60_000 });
        const root = mode === "sandbox" ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame");
        if ((await body.getAttribute("data-phase")) === "ready") await then?.(page, root);
        // What is asked for once the first page is drawn.
        await page.waitForTimeout(500);
        expect(missed).toEqual([]);
        await expect(body).toHaveAttribute("data-phase", "ready");
      });
    }
  }
}
