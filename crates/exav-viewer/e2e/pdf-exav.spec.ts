// The PDF engine in a browser: one worker a document, work dropped for pages
// scrolled past, and a browser that cannot run it told so.
import { expect, test, type Page, type Worker } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { openSample, sample } from "./samples.js";

failOnViolations();

declare global {
  interface Window {
    pdfWorkers: { live: number; built: number };
    /** When each cancelled drawing was cancelled. */
    pdfCancelled: Record<number, number>;
  }
}

/** `pages` pages, each with thousands of filled rectangles, so that drawing one takes a while. */
function pdfOf(pages: number): Buffer {
  const objects: string[] = ["<< /Type /Catalog /Pages 2 0 R >>", ""];
  const kids: string[] = [];
  let content = "";
  for (let i = 0; i < 6000; i++) content += `${(i % 40) / 40} 0.3 0.5 rg ${(i * 37) % 580} ${(i * 53) % 820} 14 9 re f\n`;
  // Object 3, drawn by every page.
  objects.push(`<< /Length ${content.length} >>\nstream\n${content}endstream`);
  for (let p = 0; p < pages; p++) {
    kids.push(`${objects.length + 1} 0 R`);
    objects.push("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 3 0 R >>");
  }
  objects[1] = `<< /Type /Pages /Count ${pages} /Kids [${kids.join(" ")}] >>`;
  let out = "%PDF-1.7\n";
  const offsets = objects.map((body, i) => {
    const at = out.length;
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return at;
  });
  const xref = out.length;
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(out, "latin1");
}

/** Counts the PDF workers of the page, and what they are asked. */
const watch = (page: Page) =>
  page.addInitScript(() => {
    window.pdfWorkers = { live: 0, built: 0 };
    window.pdfCancelled = {};
    const Native = window.Worker;
    window.Worker = class extends Native {
      private pdf: boolean;
      constructor(url: string | URL, options?: WorkerOptions) {
        super(url, options);
        this.pdf = String(url).includes("exav.worker");
        if (!this.pdf) return;
        window.pdfWorkers.live++;
        window.pdfWorkers.built++;
      }
      override postMessage(message: { type?: string; id?: number }, transfer?: unknown) {
        if (this.pdf && message.type === "cancel") window.pdfCancelled[message.id!] = performance.timeOrigin + performance.now();
        super.postMessage(message, transfer as Transferable[]);
      }
      override terminate() {
        if (this.pdf) window.pdfWorkers.live--;
        this.pdf = false;
        super.terminate();
      }
    };
  });

/** Opens the demo and gives it these files as a person would. */
async function open(page: Page, files: [string, Buffer][], params: Record<string, string> = {}) {
  await page.goto(`./?${new URLSearchParams({ lang: "en", ...params })}`);
  await page.getByTestId("file-input").setInputFiles(files.map(([name, buffer]) => ({ name, mimeType: "", buffer })));
}

const ready = (page: Page) => expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");

/** The share of a canvas's pixels that are not white. */
const inked = (page: Page) =>
  page.locator(".exav-viewer-pdf-bitmap").first().evaluate((c: HTMLCanvasElement) => {
    if (!c.width) return 0;
    const data = c.getContext("2d")!.getImageData(0, 0, c.width, c.height).data;
    let dark = 0;
    for (let i = 0; i < data.length; i += 4) if (data[i]! < 250 || data[i + 1]! < 250 || data[i + 2]! < 250) dark++;
    return dark / (data.length / 4);
  });

for (const mode of ["sandbox", "page"] as const) {
  test(`${mode}: a page is drawn and its text laid over it`, async ({ page }) => {
    await open(page, [["report.pdf", sample("report.pdf")]], mode === "page" ? { mode } : {});
    await ready(page);
    const root = mode === "sandbox" ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame");
    await expect(root.locator(".exav-viewer-pdf-text span", { hasText: "The north facade" })).toBeVisible();
    await expect
      .poll(() => root.locator(".exav-viewer-pdf-bitmap").first().evaluate((c: HTMLCanvasElement) => c.width))
      .toBeGreaterThan(300);
  });
}

test("a fast scroll over 200 pages draws at most two tiles for pages already gone", async ({ page }) => {
  test.setTimeout(180_000);
  await watch(page);
  const workers: Worker[] = [];
  page.on("worker", (w) => w.url().includes("exav.worker") && workers.push(w));
  await open(page, [["long.pdf", pdfOf(200)]], { mode: "page" });
  await ready(page);
  await expect.poll(() => inked(page), { timeout: 60_000 }).toBeGreaterThan(0.05);
  // What the worker sends, and when.
  await workers[0]!.evaluate(() => {
    const scope = self as unknown as { postMessage(m: { type: string; id: number }, t?: Transferable[]): void; sent: [string, number, number][] };
    const send = scope.postMessage.bind(self);
    scope.sent = [];
    scope.postMessage = (m, t) => {
      scope.sent.push([m.type, m.id, performance.timeOrigin + performance.now()]);
      send(m, t);
    };
  });
  const scroller = page.locator(".exav-viewer-pdf-scroller");
  await scroller.evaluate(async (s) => {
    // Two frames a step: the observer hears of the pages passed.
    const frame = () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
    for (let i = 1; i <= 60; i++) {
      s.scrollTop = ((s.scrollHeight - s.clientHeight) * i) / 60;
      await frame();
    }
  });
  // The last page is drawn in the end.
  await expect
    .poll(
      () =>
        page.locator('.exav-viewer-pdf-page[data-page="199"] .exav-viewer-pdf-bitmap').evaluate((c: HTMLCanvasElement) => c.width),
      { timeout: 60_000 },
    )
    .toBeGreaterThan(300);
  const cancelled = await page.evaluate(() => window.pdfCancelled);
  const sent = await workers[0]!.evaluate(() => (self as unknown as { sent: [string, number, number][] }).sent);
  // Pages were asked for on the way and dropped, more of them than may be late.
  expect(Object.keys(cancelled).length).toBeGreaterThan(2);
  // A tile drawn for a page already gone: the worker had sent something since
  // the cancel left, so it could have heard it, and drew the tile all the same.
  const late = sent.filter(([type, id], i) => type === "tile" && i > 0 && cancelled[id] !== undefined && sent[i - 1]![2] > cancelled[id]! + 5);
  expect(late.length).toBeLessThanOrEqual(2);
});

test("fifty replacements of the document leave one worker", async ({ page }) => {
  test.setTimeout(180_000);
  await watch(page);
  const report = sample("report.pdf");
  await open(page, [["one.pdf", report], ["two.pdf", report]], { mode: "page" });
  await ready(page);
  const button = (name: string) => page.getByRole("button", { name: new RegExp(name) }).first();
  for (let i = 0; i < 50; i++) {
    await button(i % 2 ? "one\\.pdf" : "two\\.pdf").click();
    // One in three is replaced before it has opened.
    if (i % 3) await ready(page);
  }
  await ready(page);
  await expect.poll(() => page.evaluate(() => window.pdfWorkers.live)).toBe(1);
  expect(await page.evaluate(() => window.pdfWorkers.built)).toBeGreaterThan(30);
});

test("a browser without WebAssembly is told the engine cannot run", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "WebAssembly", { value: undefined });
  });
  await openSample(page, "report.pdf", { mode: "page" });
  await expect(page.locator(".demo-frame")).toContainText("The PDF engine of this viewer cannot run in this browser.");
});
