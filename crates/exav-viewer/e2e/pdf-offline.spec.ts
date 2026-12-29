// After `prefetch`, a PDF opens with the network gone. The browser's HTTP cache
// is what holds the files, so the demo is served here as a deployment that may
// keep them would serve it.
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test as base, type Page } from "@playwright/test";

import { pdfOfObjects } from "./pdf-make.js";

// WebKit keeps no HTTP cache in the private session Playwright's contexts are:
// there the test runs in a profile of its own.
const test = base.extend({
  context: async ({ context, playwright, browserName, launchOptions, contextOptions, viewport }, use, testInfo) => {
    if (browserName !== "webkit") return use(context);
    const own = await playwright.webkit.launchPersistentContext(testInfo.outputPath("profile"), { ...launchOptions, ...contextOptions, viewport });
    await use(own);
    await own.close();
  },
});

const DIST = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "demo", "dist");
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".css": "text/css",
  ".json": "application/json",
  ".wasm": "application/wasm",
  ".woff2": "font/woff2",
};

/**
 * A Russian word in an Arial the file does not hold: the substitutes built into
 * the module have no Cyrillic, so one of the package's Latin fonts is drawn
 * with. Its ToUnicode gives the characters back.
 */
const WORD = "Привет";
const hex = (n: number) => n.toString(16).padStart(4, "0");
const stream = (body: string) => `<< /Length ${body.length} >>\nstream\n${body}\nendstream`;
const DOCUMENT = pdfOfObjects([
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

let server: http.Server;
let origin: string;
/**
 * What was asked of the server once it went down; null while it answers. The
 * browser's offline emulation does not reach every worker of a sandboxed frame.
 */
let missed: string[] | null;

test.beforeEach(() => void (missed = null));

test.beforeAll(async () => {
  server = http.createServer((request, response) => {
    const asked = decodeURIComponent(new URL(request.url!, "http://x").pathname);
    if (missed) {
      missed.push(asked);
      return void request.socket.destroy();
    }
    const file = path.join(DIST, asked.endsWith("/") ? `${asked}index.html` : asked);
    if (!file.startsWith(DIST) || !fs.existsSync(file)) return void response.writeHead(404).end();
    response.writeHead(200, {
      "Content-Type": TYPES[path.extname(file)] ?? "application/octet-stream",
      "Cache-Control": "public, max-age=31536000, immutable",
      // The sandboxed frame's origin is opaque: its own files are another origin's to it.
      "Access-Control-Allow-Origin": "*",
    });
    fs.createReadStream(file).pipe(response);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

test.afterAll(() => void server.close());

const root = (page: Page, mode: string) => (mode === "sandbox" ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame"));

for (const mode of ["page", "sandbox"] as const) {
  test(`${mode}: a PDF opens offline once prefetched`, async ({ page, context, browserName }) => {
    // WebKit does not answer a sandboxed frame's `fetch` from its cache.
    test.skip(browserName === "webkit" && mode === "sandbox", "nothing to hold the frame's files");
    await page.goto(`${origin}/?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }) })}`);
    await page.waitForFunction(() => "exavPrefetch" in window);
    await page.evaluate(() => (window as unknown as { exavPrefetch(formats: string[]): Promise<void> }).exavPrefetch(["pdf"]));
    // Nothing of the prefetch stays.
    await expect(page.locator("iframe")).toHaveCount(0);

    missed = [];
    await context.setOffline(true);
    await page.getByTestId("file-input").setInputFiles([{ name: "offline.pdf", mimeType: "", buffer: DOCUMENT }]);
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    await expect(root(page, mode).locator(".exav-viewer-pdf-text span", { hasText: WORD })).toBeVisible();
    // The host page shows the warnings, for the frame too.
    await expect(root(page, "page").getByText("in a font that is missing")).toHaveCount(0);
    // Drawn with the package's font: the page holds ink.
    await expect
      .poll(() =>
        root(page, mode)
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
    // Detection's own worker is not the format's: without it, name and type decide.
    expect(missed!.filter((path) => !path.includes("sniff.worker"))).toEqual([]);
  });
}
