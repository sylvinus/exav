// A page with one very large picture, on an iPad's viewport: exav's engine
// draws it without holding the picture whole. Linux's WebKit stands in for
// Safari: what is measured is the growth of the resident memory of its web
// processes.
import fs from "node:fs";
import zlib from "node:zlib";

import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { pdfOfObjects } from "./pdf-make.js";
import { sample } from "./samples.js";

failOnViolations();
test.use({ viewport: { width: 820, height: 1180 }, deviceScaleFactor: 2, hasTouch: true });

const WIDTH = 9000;
const HEIGHT = 10000;
const LINES = 300_000;
const MB = 1024 * 1024;
/** Well under what ends a tab on an iPad. */
const BOUND = 768 * MB;

/** A0, one indexed Flate picture of 90 megapixels under `LINES` stroked lines. */
function hugePdf(): Buffer {
  const pixels = Buffer.alloc(WIDTH * HEIGHT);
  for (let y = 0; y < HEIGHT; y++) {
    const row = y * WIDTH;
    for (let x = 0; x < WIDTH; x++) pixels[row + x] = ((x >> 6) + (y >> 6) * 7) & 255;
  }
  const palette = Array.from({ length: 256 }, (_, i) => [i, 255 - i, (i * 5) & 255].map((v) => v.toString(16).padStart(2, "0")).join("")).join("");
  const picture = zlib.deflateSync(pixels, { level: 6 }).toString("latin1");
  let drawing = "q 2384 0 0 3370 0 0 cm /I Do Q 0.2 w\n";
  for (let i = 0; i < LINES; i++) drawing += `${(i * 37) % 2384} ${(i * 53) % 3370} m ${((i * 37) % 2384) + 9} ${((i * 53) % 3370) + 5} l S\n`;
  const content = zlib.deflateSync(drawing).toString("latin1");
  return pdfOfObjects([
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 2384 3370] /Resources << /XObject << /I 5 0 R >> >> /Contents 4 0 R >>",
    `<< /Length ${content.length} /Filter /FlateDecode >>\nstream\n${content}\nendstream`,
    `<< /Type /XObject /Subtype /Image /Width ${WIDTH} /Height ${HEIGHT} /BitsPerComponent 8 /ColorSpace [/Indexed /DeviceRGB 255 <${palette}>] /Filter /FlateDecode /Length ${picture.length} >>\nstream\n${picture}\nendstream`,
  ]);
}

/** Resident bytes of every WebKit web process. */
function webProcesses(): number {
  let kb = 0;
  for (const pid of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(pid)) continue;
    try {
      const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      if (/^Name:\s+\S*WebProces/m.test(status)) kb += Number(/VmRSS:\s+(\d+)/.exec(status)?.[1] ?? 0);
    } catch {
      // The process ended.
    }
  }
  return kb * 1024;
}

const open = (page: Page, name: string, buffer: Buffer) => page.getByTestId("file-input").setInputFiles([{ name, mimeType: "", buffer }]);

/** Whether the page's canvas has the picture at its centre. */
const pictured = (page: Page) =>
  page
    .locator(".demo-frame .exav-viewer-pdf-bitmap")
    .first()
    .evaluate((c: HTMLCanvasElement) => {
      // Not the 300 x 150 of a canvas nothing was drawn on.
      if (c.width <= 600) return false;
      const [r, g, , a] = c.getContext("2d")!.getImageData(c.width >> 1, c.height >> 1, 1, 1).data;
      return a === 255 && (r !== 255 || g !== 255);
    });

test("a 90 megapixel picture under 300,000 lines is drawn within the memory bound", async ({ page, browserName }) => {
  test.skip(browserName !== "webkit", "the ceiling is Safari's");
  test.skip(process.platform !== "linux", "memory is read from /proc");
  test.setTimeout(240_000);
  const file = hugePdf();
  await page.goto("./?lang=en&mode=page");
  // The demo, the module and a worker are in the baseline.
  await open(page, "report.pdf", sample("report.pdf"));
  await expect(page.locator(".demo-frame .exav-viewer-pdf-text span").first()).toBeVisible();
  const before = webProcesses();
  let peak = before;
  const sampler = setInterval(() => (peak = Math.max(peak, webProcesses())), 25);
  try {
    await open(page, "plan.pdf", file);
    await expect.poll(() => pictured(page), { timeout: 180_000 }).toBe(true);
    await page.waitForTimeout(1000);
  } finally {
    clearInterval(sampler);
  }
  test.info().annotations.push({ type: "memory", description: `grew ${((peak - before) / MB).toFixed(0)} MB` });
  expect(peak - before).toBeLessThan(BOUND);
});
