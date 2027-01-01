// What a reader does with a Word document, a workbook and a deck beyond reading
// them: finding, moving with the keys, widening a column. The files are the
// demo's examples and make-samples.mjs's.
import fs from "node:fs";
import { fileURLToPath } from "node:url";

import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { decodePng, find } from "./pixels.js";
import { openSample } from "./samples.js";
import { storedZip } from "./zip.js";

failOnViolations();

const EXAMPLES = fileURLToPath(new URL("../demo/examples/files/office/", import.meta.url));

for (const mode of ["sandbox", "page"] as const) {
  test.describe(mode, () => {
    const params = { ...(mode === "page" && { mode }) };
    const inside = (page: Page) => (mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox"));
    const ready = (page: Page) => expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready", { timeout: 60_000 });

    for (const name of ["handbook.docx", "workbook.xlsx", "deck.pptx"]) {
      test(`${name} is drawn`, async ({ page }) => {
        await page.goto(`./?${new URLSearchParams({ lang: "en", ...params })}`);
        await page.getByTestId("file-input").setInputFiles({ name, mimeType: "", buffer: fs.readFileSync(EXAMPLES + name) });
        await ready(page);
        const ink = async () => find(decodePng(await page.locator(".demo-frame .exav-viewer-surface").screenshot()), (r, g, b) => r < 160 && g < 160 && b < 160).count;
        await expect.poll(ink).toBeGreaterThan(500);
      });
    }

    test("a Chinese document is drawn with the device's glyphs when no font file has them", async ({ page }) => {
      const text = (s: string) => new TextEncoder().encode(s);
      const W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
      const buffer = storedZip([
        ["[Content_Types].xml", text(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`)],
        ["_rels/.rels", text(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`)],
        ["word/document.xml", text(`<w:document xmlns:w="${W}"><w:body><w:p><w:r><w:rPr><w:sz w:val="96"/></w:rPr><w:t>一一一一一一</w:t></w:r></w:p></w:body></w:document>`)],
      ]);
      await page.goto(`./?${new URLSearchParams({ lang: "en", ...params })}`);
      await page.getByTestId("file-input").setInputFiles({ name: "one.docx", mimeType: "", buffer });
      await ready(page);
      // The character is a level line: six are a long, low mark, and six boxes are not.
      await expect
        .poll(async () => {
          const { box } = find(decodePng(await page.locator(".demo-frame .exav-viewer-surface").screenshot()), (r, g, b) => r < 100 && g < 100 && b < 100);
          return box ? box.width / box.height : 0;
        })
        .toBeGreaterThan(25);
    });

    test("a word is found in a deck's second slide, from the panel", async ({ page }) => {
      await openSample(page, "visit.pptx", params);
      await ready(page);
      await page.getByRole("button", { name: "Find in the document" }).click();
      await page.locator(".exav-viewer-find input").fill("actions");
      // "See the actions" on the first slide, the title of the second.
      await expect(inside(page).locator(".exav-viewer-find-box")).toHaveCount(1);
      await page.locator(".exav-viewer-find input").press("Enter");
      await expect(page.getByText("Slide 2 / 2")).toBeVisible();
      await expect(inside(page).locator(".exav-viewer-slides-current")).toHaveCount(1);
    });

    test("a deck moves with the arrows, and stops at its ends", async ({ page }) => {
      await openSample(page, "visit.pptx", params);
      await ready(page);
      const slides = inside(page).locator(".exav-viewer-slides");
      await slides.press("ArrowRight");
      await expect(page.getByText("Slide 2 / 2")).toBeVisible();
      await slides.press("ArrowRight");
      await expect(page.getByText("Slide 2 / 2")).toBeVisible();
      await slides.press("Home");
      await expect(page.getByText("Slide 1 / 2")).toBeVisible();
    });

    test("a sheet's cells are said as the arrows reach them, a column widened by its edge moves the rest", async ({ page }) => {
      await openSample(page, "quote.xlsx", params);
      await ready(page);
      const grid = inside(page).locator(".exav-viewer-sheet-scroller");
      const said = inside(page).locator(".exav-viewer-sheet-said");
      await grid.click({ position: { x: 60, y: 30 } });
      await expect(said).toHaveText("A1 Item");
      await grid.press("ArrowRight");
      await expect(said).toHaveText("B1 Quantity");
      // Column A is 176 px wide, after the 46 of the row numbers.
      const box = (await grid.boundingBox())!;
      await page.mouse.move(box.x + 46 + 176, box.y + 10);
      await page.mouse.down();
      await page.mouse.move(box.x + 46 + 276, box.y + 10, { steps: 4 });
      await page.mouse.up();
      await grid.click({ position: { x: 46 + 250, y: 30 } });
      await expect(said).toHaveText("A1 Item");
    });
  });
}
