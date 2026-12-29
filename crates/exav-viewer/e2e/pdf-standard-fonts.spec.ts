// exav's PDF engine and the substitutes of the standard fonts: a file is asked
// for when a page names a font the document does not hold, and only then.
import { expect, test, type BrowserContext, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { pdfOfLines, pdfOfObjects } from "./pdf-make.js";

failOnViolations();

const FILE = /\/Foxit\w+[^/]*\.pfb$/;

/** A square and no text. */
function drawingPdf(): Buffer {
  const content = "0 0 1 rg 50 50 200 200 re f";
  return pdfOfObjects([
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>",
    `<< /Length ${content.length} >>\nstream\n${content}\nendstream`,
  ]);
}

/** Says which files were asked; `present: false` answers 404. */
async function fontServer(context: BrowserContext, present: boolean) {
  const asked: string[] = [];
  await context.route(FILE, (route) => {
    asked.push(route.request().url().replace(/^.*\/(Foxit[A-Za-z]+)[^/]*\.pfb$/, "$1"));
    return present ? route.fallback() : route.fulfill({ status: 404, headers: { "access-control-allow-origin": "*" }, body: "" });
  });
  return asked;
}

async function open(page: Page, mode: "page" | "sandbox", buffer: Buffer) {
  await page.goto(`./?${new URLSearchParams({ lang: "en",...(mode === "page" && { mode }) })}`);
  await page.getByTestId("file-input").setInputFiles([{ name: "fonts.pdf", mimeType: "", buffer }]);
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
}

const view = (page: Page, mode: "page" | "sandbox") =>
  mode === "sandbox" ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame");

/** Whether some canvas of the page shown has a dark pixel. */
const inked = (page: Page) =>
  page
    .locator(".demo-frame canvas")
    .first()
    .evaluate((canvas: HTMLCanvasElement) => {
      const data = canvas.getContext("2d")!.getImageData(0, 0, canvas.width, canvas.height).data;
      for (let i = 0; i < data.length; i += 4) if (data[i + 3]! > 0 && data[i]! < 128) return true;
      return false;
    });

for (const mode of ["page", "sandbox"] as const) {
  test(`${mode}: a page in a standard font asks for its file once, and draws and reads its text`, async ({ page, context }) => {
    const asked = await fontServer(context, true);
    await open(page, mode, pdfOfLines([["Hello standard fonts"]]));
    await expect(view(page, mode).locator(".exav-viewer-pdf-text").first()).toContainText("Hello standard fonts", { timeout: 30_000 });
    // The host page shows the warnings, for the frame too.
    await expect(view(page, "page").getByText("in a font that is missing")).toHaveCount(0);
    expect(asked).toEqual(["FoxitSans"]);
    if (mode === "page") await expect.poll(() => inked(page)).toBe(true);
  });
}

test("a page is shown without the text whose font has not come, and with it once it has", async ({ page, context }) => {
  let answer!: () => void;
  const late = new Promise<void>((resolve) => (answer = resolve));
  const asked: string[] = [];
  await context.route(FILE, async (route) => {
    asked.push(route.request().url());
    await late;
    await route.fallback();
  });
  await open(page, "page", pdfOfLines([["Hello standard fonts"]]));
  const canvas = page.locator(".demo-frame canvas").first();
  // Painted white, at its size.
  await expect.poll(() => canvas.evaluate((c: HTMLCanvasElement) => c.getContext("2d")!.getImageData(0, 0, 1, 1).data[3])).toBe(255);
  expect(asked).toHaveLength(1);
  expect(await inked(page)).toBe(false);
  // The page says why, in a status, over it: the page keeps its place and size.
  const sign = page.locator(".demo-frame").getByRole("status").filter({ hasText: "Text is loading" });
  const box = page.locator(".demo-frame .exav-viewer-pdf-page").first();
  await expect(sign).toBeVisible();
  const withSign = await box.boundingBox();
  answer();
  await expect.poll(() => inked(page)).toBe(true);
  await expect(page.locator(".demo-frame .exav-viewer-pdf-font-wait")).toHaveCount(0);
  expect(await box.boundingBox()).toEqual(withSign);
});

test("a standard font that cannot be had is said", async ({ page, context }) => {
  const asked = await fontServer(context, false);
  await open(page, "page", pdfOfLines([["Hello standard fonts"]]));
  await expect(view(page, "page").getByText("in a font that is missing").first()).toBeVisible({ timeout: 30_000 });
  expect(asked).toEqual(["FoxitSans"]);
});

test("a PDF with no text asks for no font", async ({ page, context }) => {
  const asked = await fontServer(context, true);
  await open(page, "page", drawingPdf());
  await expect.poll(() => inked(page), { timeout: 30_000 }).toBe(true);
  expect(asked).toEqual([]);
});
