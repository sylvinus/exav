// The layers of a PDF drawn by exav's engine: their list in the side panel, and
// the drawing, the text, the links and the find that follow a switch.
import { expect, test, type FrameLocator, type Locator, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { accessible, pdfOfObjects } from "./pdf-make.js";

failOnViolations();

const stream = (content: string) => `<< /Length ${content.length} >>\nstream\n${content}\nendstream`;

/** "Walls" is locked, "Secrets" starts off and holds a red square, words and a link. */
const DOCUMENT = pdfOfObjects([
  "<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [6 0 R 7 0 R] /D << /OFF [7 0 R] /Locked [6 0 R] /Order [6 0 R [(Overlays) 7 0 R]] >> >> >>",
  "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 4 0 R /Resources << /Font << /F 5 0 R >> /Properties << /W 6 0 R /S 7 0 R >> >> /Annots [8 0 R] >>",
  stream("/OC /W BDC 0 g 20 20 40 40 re f EMC BT /F 16 Tf 20 360 Td (Ground plan) Tj ET /OC /S BDC 1 0 0 rg 100 20 40 40 re f BT /F 16 Tf 20 200 Td (The hidden cellar) Tj ET EMC"),
  "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  "<< /Type /OCG /Name (Walls) >>",
  "<< /Type /OCG /Name (Secrets) >>",
  "<< /Type /Annot /Subtype /Link /Rect [20 190 200 220] /OC 7 0 R /A << /S /URI /URI (https://example.org/cellar) >> >>",
]);

/** The colour of the drawn page at the point (x, y) of it, in points from the top left. */
const colour = (inside: Locator | FrameLocator, x: number, y: number) =>
  inside.locator(".exav-viewer-pdf-bitmap").evaluate(
    (canvas: HTMLCanvasElement, [fx, fy]) => {
      if (!canvas.width) return null;
      return [...canvas.getContext("2d")!.getImageData(Math.floor(canvas.width * fx!), Math.floor(canvas.height * fy!), 1, 1).data].slice(0, 3);
    },
    [x / 300, y / 400],
  );

async function open(page: Page, mode: "page" | "sandbox") {
  await page.goto(`./?${new URLSearchParams({ lang: "en",...(mode === "page" && { mode }) })}`);
  await page.getByTestId("file-input").setInputFiles({ name: "layers.pdf", mimeType: "", buffer: DOCUMENT });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  await page.getByRole("button", { name: "Find in the document" }).click();
  return mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`in the ${mode}`, () => {
    test("are listed, and a switch is followed by the drawing, the text, the links and the find", async ({ page }) => {
      const inside = await open(page, mode);
      const list = page.locator(".exav-viewer-layers");
      const walls = list.getByRole("checkbox", { name: "Walls" });
      const secrets = list.getByRole("checkbox", { name: "Secrets" });
      await expect(list).toContainText("Overlays");
      await expect(walls).toBeChecked();
      await expect(walls).toBeDisabled();
      await expect(secrets).not.toBeChecked();

      const text = inside.locator(".exav-viewer-pdf-text");
      const link = inside.locator(".exav-viewer-pdf-link");
      await expect(text).toContainText("Ground plan");
      await expect(text).not.toContainText("cellar");
      await expect(link).toHaveCount(0);
      await expect.poll(() => colour(inside, 120, 360)).toEqual([255, 255, 255]);
      const find = page.getByRole("searchbox", { name: "Find in the document" });
      await find.fill("cellar");
      const status = page.locator(".exav-viewer-find-status");
      await expect(status).toHaveText("No match");

      await secrets.check();
      await expect.poll(() => colour(inside, 120, 360)).toEqual([255, 0, 0]);
      await expect(text).toContainText("The hidden cellar");
      await expect(link).toHaveCount(1);
      await expect(status).toHaveText("1 of 1");
      await accessible(page, ".demo-frame .exav-viewer-rails");

      await secrets.uncheck();
      await expect.poll(() => colour(inside, 120, 360)).toEqual([255, 255, 255]);
      await expect(text).not.toContainText("cellar");
      await expect(status).toHaveText("No match");
      // The locked one stays through "None".
      await page.getByRole("button", { name: "None" }).click();
      await expect(walls).toBeChecked();
    });
  });
}
