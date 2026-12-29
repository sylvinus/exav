// The lights and the default colour of a part that states none: a light blue
// grey, on the face of a cube that the first view looks at.
import { expect, test } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { needsWebGL } from "./webgl.js";

failOnViolations();
needsWebGL();

/** A cube of side 10 as ASCII STL. */
function cube(): Buffer {
  const v = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => [i & 1, (i >> 1) & 1, (i >> 2) & 1].map((c) => c * 10).join(" "));
  const faces = [[0, 2, 3, 1], [4, 5, 7, 6], [0, 1, 5, 4], [2, 6, 7, 3], [0, 4, 6, 2], [1, 3, 7, 5]];
  const facet = (a: number, b: number, c: number) => `facet normal 0 0 0\nouter loop\nvertex ${v[a]}\nvertex ${v[b]}\nvertex ${v[c]}\nendloop\nendfacet\n`;
  return Buffer.from(`solid cube\n${faces.map(([a, b, c, d]) => facet(a!, b!, c!) + facet(a!, c!, d!)).join("")}endsolid cube\n`);
}

test("a part with no colour of its own is a light blue grey", async ({ page }) => {
  await page.goto("./?lang=en&mode=page");
  await page.getByTestId("file-input").setInputFiles({ name: "cube.stl", mimeType: "", buffer: cube() });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  const canvas = page.locator(".demo-frame .exav-viewer-body canvas").first();
  const middle = async () => {
    const png = (await canvas.screenshot()).toString("base64");
    return page.evaluate(async (data) => {
      const image = await createImageBitmap(new Blob([Uint8Array.from(atob(data), (c) => c.charCodeAt(0))]));
      const context = new OffscreenCanvas(image.width, image.height).getContext("2d")!;
      context.drawImage(image, 0, 0);
      return [...context.getImageData(image.width >> 1, image.height >> 1, 1, 1).data.slice(0, 3)];
    }, png);
  };
  // Red of the face: about 176 to 182, and 127 in the darker grey the lights
  // of this view would give 0x8c97a8.
  await expect.poll(async () => (await middle())[0]).toBeGreaterThan(160);
  const [r, g, b] = await middle();
  expect(r!).toBeLessThan(200);
  expect(b! - r!).toBeGreaterThan(10);
  expect(g!).toBeGreaterThan(r!);
});
