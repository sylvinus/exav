// exav's PDF engine and the predefined CMaps: the file is asked for when a page
// names one, once, and only then.
import { expect, test, type BrowserContext, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { pdfOfObjects } from "./pdf-make.js";
import { sample } from "./samples.js";

failOnViolations();

const FILE = /\/cmaps[^/]*\.brotli$/;

/** Text in a font that is not in the file, coded by a predefined CMap. */
function cmapPdf(): Buffer {
  const content = "BT /J 80 Tf 10 200 Td <30423002 4E9C> Tj ET";
  return pdfOfObjects([
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R /Resources << /Font << /J 5 0 R >> >> >>",
    `<< /Length ${content.length} >>\nstream\n${content}\nendstream`,
    "<< /Type /Font /Subtype /Type0 /BaseFont /Unknown /Encoding /UniJIS-UCS2-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 /BaseFont /Unknown " +
      "/CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> /FontDescriptor << /Type /FontDescriptor /FontName /Unknown /Flags 4 >> >>] >>",
  ]);
}

/** Says how often the file of the CMaps was asked; `present: false` answers 404. */
async function cmapServer(context: BrowserContext, present: boolean) {
  const asked: string[] = [];
  await context.route(FILE, (route) => {
    asked.push(route.request().url());
    return present ? route.fallback() : route.fulfill({ status: 404, headers: { "access-control-allow-origin": "*" }, body: "" });
  });
  return asked;
}

async function open(page: Page, mode: "page" | "sandbox", buffer: Buffer) {
  await page.goto(`./?${new URLSearchParams({ lang: "en",...(mode === "page" && { mode }) })}`);
  await page.getByTestId("file-input").setInputFiles([{ name: "cmaps.pdf", mimeType: "", buffer }]);
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
}

const view = (page: Page, mode: "page" | "sandbox") =>
  mode === "sandbox" ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame");

for (const mode of ["page", "sandbox"] as const) {
  test(`${mode}: a page naming a predefined CMap asks for the file once, and its text is read`, async ({ page, context }) => {
    const asked = await cmapServer(context, true);
    await open(page, mode, cmapPdf());
    await expect(view(page, mode).locator(".exav-viewer-pdf-text").first()).toContainText("\u3042\u3002\u4E9C", { timeout: 30_000 });
    // The host page shows the warnings, for the frame too.
    await expect(view(page, "page").getByText("in a font that is missing")).toHaveCount(0);
    expect(asked).toHaveLength(1);
  });
}

test("without the file of the CMaps, the page says a font is missing", async ({ page, context }) => {
  const asked = await cmapServer(context, false);
  await open(page, "page", cmapPdf());
  await expect(view(page, "page").getByText("in a font that is missing").first()).toBeVisible({ timeout: 30_000 });
  expect(asked).toHaveLength(1);
});

test("a PDF that names no CMap does not ask for them", async ({ page, context }) => {
  const asked = await cmapServer(context, true);
  await open(page, "page", sample("report.pdf"));
  await expect(view(page, "page").locator(".exav-viewer-pdf-text").first()).not.toBeEmpty({ timeout: 30_000 });
  expect(asked).toEqual([]);
});
