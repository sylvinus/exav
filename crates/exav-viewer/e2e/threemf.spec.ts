// A 3MF package in the demo, in the page and in the sandboxed frame: the
// objects its build items reach, with their component transforms and base
// material colours, and its figures in the unit the file states.
// pair.3mf (fixtures/make-samples.mjs): two boxes of 1 x 2 x 3 inches, one red
// and blue, side by side along x, as an object of two components.
// slicer.3mf: two boxes of 10 x 20 x 30 mm whose object is in another part of
// the package (the production extension). colors.3mf: a box with a colour
// group, a colour at each corner. textured.3mf: a box with a texture, a red
// image of the package.
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { decodePng, find, type Pixels } from "./pixels.js";
import { openSample } from "./samples.js";
import { needsWebGL } from "./webgl.js";
import { storedZip } from "./zip.js";

failOnViolations();
needsWebGL();

async function canvasPixels(page: Page, frame: boolean): Promise<Pixels> {
  const canvas = (frame ? page.frameLocator(".demo-frame iframe.exav-viewer-sandbox") : page.locator(".demo-frame")).locator(".exav-viewer-model-canvas");
  let last = decodePng(await canvas.screenshot({ animations: "disabled" }));
  for (let i = 0; i < 20; i++) {
    await page.waitForTimeout(150);
    const next = decodePng(await canvas.screenshot({ animations: "disabled" }));
    if (next.data.length === last.data.length && next.data.every((v, k) => v === last.data[k])) return next;
    last = next;
  }
  return last;
}

for (const mode of ["page", "sandbox"] as const) {
  const params = (more: Record<string, string> = {}) => ({ ...(mode === "page" && { mode }), ...more });

  test.describe(`in the ${mode}`, () => {
    test("a 3MF has its size, surface and volume in the unit its file states", async ({ page }) => {
      await openSample(page, "pair.3mf", params());
      await expect(page.locator(".exav-viewer-rails")).toContainText(/Pieces\s*2/);
      const text = (await page.locator(".exav-viewer-rails").innerText()).replace(/\s+/g, " ");
      // The two boxes: 3 x 2 x 3 inches, 44 square inches of surface, 12 cubic inches.
      expect(text).toContain("3 × 2 × 3 in");
      expect(text).toContain("44 in²");
      expect(text).toContain("12 in³");
      expect(text).toContain("Closed surface");
      expect(text).toContain("24");
      // The file states its unit: no note about one it does not state.
      expect(text).not.toContain("states no unit");
    });

    test("a 3MF is drawn with the colours of its base materials, both components of the object", async ({ page }) => {
      await openSample(page, "pair.3mf", params());
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
      const pixels = await canvasPixels(page, mode === "sandbox");
      const red = find(pixels, (r, g, b) => r > b + 40 && r > g + 40);
      const blue = find(pixels, (r, g, b) => b > r + 40 && b > g + 20);
      expect(red.count).toBeGreaterThan(300);
      expect(blue.count).toBeGreaterThan(300);
    });

    test("a 3MF is drawn with the texture of its package, which is red", async ({ page }) => {
      await openSample(page, "textured.3mf", params());
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
      // The texture is not left out, and no extension is.
      await expect(page.locator(".exav-viewer-warnings")).toHaveCount(0);
      const pixels = await canvasPixels(page, mode === "sandbox");
      expect(find(pixels, (r, g, b) => r > g + 60 && r > b + 60).count).toBeGreaterThan(300);
    });

    test("a 3MF whose objects are in a part of their own, as slicers write it, is read from that part", async ({ page }) => {
      await openSample(page, "slicer.3mf", params());
      await expect(page.locator(".exav-viewer-rails")).toContainText(/Pieces\s*2/);
      const text = (await page.locator(".exav-viewer-rails").innerText()).replace(/\s+/g, " ");
      // Two boxes of 10 x 20 x 30 mm, 20 mm apart along x, in the part's own unit.
      expect(text).toContain("30 × 20 × 30 mm");
      expect(text).toContain("12,000 mm³");
      expect(text).toContain("Closed surface");
      expect(text).toContain("Triangles drawn 24");
      // The file has no extension that is left out.
      await expect(page.locator(".exav-viewer-warnings")).toHaveCount(0);
    });

    test("an object of type other that a component names is not drawn, and the page says so", async ({ page }) => {
      await openSample(page, "slicer-other.3mf", params());
      await expect(page.locator(".exav-viewer-rails")).toContainText(/Pieces\s*2/);
      // The two boxes of the part, as without it: the third component is left out.
      expect((await page.locator(".exav-viewer-rails").innerText()).replace(/\s+/g, " ")).toContain("30 × 20 × 30 mm");
      await expect(page.locator(".exav-viewer-warnings")).toHaveText("1 object of type “other” is not drawn: a 3MF file may not build it.");
    });

    test("a 3MF with colour groups is drawn with the colour of each corner", async ({ page }) => {
      await openSample(page, "colors.3mf", params());
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
      const pixels = await canvasPixels(page, mode === "sandbox");
      const red = find(pixels, (r, g, b) => r > g + 80 && r > b + 80);
      const green = find(pixels, (r, g, b) => g > r + 80 && g > b + 80);
      const blue = find(pixels, (r, g, b) => b > r + 80 && b > g + 80);
      expect(red.count).toBeGreaterThan(150);
      expect(green.count).toBeGreaterThan(150);
      expect(blue.count).toBeGreaterThan(150);
      await expect(page.locator(".exav-viewer-warnings")).toHaveCount(0);
    });

    test("a ZIP named .3mf with no model part is an error, and a 3MF is not an archive listing", async ({ page }) => {
      await page.goto(`./?${new URLSearchParams({ lang: "en", ...params() })}`);
      const notes = storedZip([["readme.txt", new TextEncoder().encode("no model here")]]);
      await page.getByTestId("file-input").setInputFiles([{ name: "empty.3mf", mimeType: "", buffer: notes }]);
      await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "error");
      await expect(page.locator(".exav-viewer-model-canvas")).toHaveCount(0);
    });

    test("a ZIP that holds a 3D model part opens as a 3MF whatever it is named", async ({ page }) => {
      await page.goto(`./?${new URLSearchParams({ lang: "en", ...params() })}`);
      // pair.3mf's own bytes, given the name of a plain archive.
      const bytes = await page.evaluate(async () => (await fetch("./e2e/samples/pair.3mf")).arrayBuffer().then((b) => Array.from(new Uint8Array(b))));
      await page.getByTestId("file-input").setInputFiles([{ name: "parts.zip", mimeType: "application/zip", buffer: Buffer.from(bytes) }]);
      await expect(page.locator(".exav-viewer-rails")).toContainText("3 × 2 × 3 in");
    });
  });
}

test("a 3MF past the triangle limit is read in part, and says so", async ({ page }) => {
  // The demo gives its model options to the engines in the page only.
  await openSample(page, "pair.3mf", { mode: "page", maxTriangles: "10" });
  await expect(page.locator(".exav-viewer-rails")).toContainText("Figures of the part read");
  await expect(page.locator(".exav-viewer-warnings")).toBeVisible();
});
