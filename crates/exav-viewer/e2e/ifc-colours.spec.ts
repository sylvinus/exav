// An IFC element the file gives no colour is drawn in its class's: walls and
// slabs in neutral greys, not in a hue made from the class's name. The sample
// is a box of four walls on a slab with no styles (fixtures/make-samples.mjs).
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { decodePng } from "./pixels.js";
import { openSample } from "./samples.js";
import { needsWebGL } from "./webgl.js";

failOnViolations();
needsWebGL();

const swatch = (page: Page, layer: string) => page.locator(".exav-viewer-layer", { hasText: layer }).locator(".exav-viewer-swatch");

for (const mode of ["page", "sandbox"] as const) {
  test(`walls and slabs without a colour are neutral, in the layer list and drawn (${mode})`, async ({ page }) => {
    await openSample(page, "house.ifc", mode === "page" ? { mode } : {});
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    // The class table's colours: IFCWALL #d9d6cf and IFCSLAB #c4c4c0.
    await expect(swatch(page, "IFCWALL")).toHaveCSS("background-color", "rgb(217, 214, 207)");
    await expect(swatch(page, "IFCSLAB")).toHaveCSS("background-color", "rgb(196, 196, 192)");
    // What is drawn: the model is there, and none of it has a hue.
    const canvas = mode === "page" ? page.locator(".demo-frame .exav-viewer-model-canvas") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox").locator(".exav-viewer-model-canvas");
    await expect(canvas).toHaveCount(1);
    await page.locator(".exav-viewer-tools").evaluateAll((els) => els.forEach((e) => ((e as HTMLElement).style.visibility = "hidden")));
    let hued = -1;
    let drawn = 0;
    // The first frames may not be there yet.
    await expect
      .poll(async () => {
        const p = decodePng(await canvas.screenshot({ animations: "disabled" }));
        hued = 0;
        drawn = 0;
        for (let i = 0; i < p.data.length; i += 4) {
          const [r, g, b] = [p.data[i]!, p.data[i + 1]!, p.data[i + 2]!];
          // Darker than the white ground and its pale grid.
          if (Math.min(r, g, b) < 215) drawn++;
          if (Math.max(r, g, b) - Math.min(r, g, b) > 50) hued++;
        }
        return drawn;
      })
      .toBeGreaterThan(20_000);
    expect(hued).toBeLessThan(500);
  });
}
