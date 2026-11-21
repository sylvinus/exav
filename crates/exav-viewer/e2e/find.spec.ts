// The text search of a DWG or DXF drawing: the find box of the side panel, the
// view going to each hit and a box over it. Run on the demo's text-styles
// drawing: ten lines "S-NAME (font): Sphinx of black quartz, judge my vow
// 0123456789", eight in outline fonts and two (romans, simplex) in the stroke
// font, which is drawn as lines: all ten are found, the stroke ones from the
// records the tessellator keeps for the search.
import { fileURLToPath } from "node:url";

import { expect, test, type Locator, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { decodePng } from "./pixels.js";
import { needsWebGL } from "./webgl.js";

failOnViolations();
needsWebGL();

const TEXT_STYLES = fileURLToPath(new URL("../demo/examples/files/cad/text-styles.dxf", import.meta.url));

interface Region {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** What the view shows (`controllers.viewport`), which a sandboxed frame works out only once it is followed. */
async function region(page: Page): Promise<Region> {
  for (let i = 0; i < 100; i++) {
    const shown = await page.evaluate(() => {
      const s = (window as unknown as { exavDemo: { session(): { controllers: { get(): { viewport: { get(): { region: unknown } | null; subscribe(f: () => void): void } } } } } }).exavDemo.session();
      const viewport = s.controllers.get().viewport;
      const w = window as unknown as { followed?: boolean };
      if (!w.followed) {
        w.followed = true;
        viewport.subscribe(() => {});
      }
      return viewport.get()?.region ?? null;
    });
    if (shown) return shown as Region;
    await page.waitForTimeout(100);
  }
  throw new Error("the viewport is not known");
}

async function open(page: Page, mode: "page" | "sandbox"): Promise<{ input: Locator; status: Locator; hit: Locator; canvas: Locator }> {
  await page.goto(`./?${new URLSearchParams({ lang: "en", ...(mode === "page" && { mode }) })}`);
  await page.getByTestId("file-input").setInputFiles(TEXT_STYLES);
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  const inside = mode === "page" ? page.locator(".demo-frame") : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox");
  return {
    input: page.getByRole("searchbox", { name: "Find in the drawing" }),
    status: page.locator(".exav-viewer-find-status"),
    hit: inside.locator(".exav-viewer-cad-hit"),
    canvas: inside.locator(".exav-viewer-cad-canvas"),
  };
}

/** The distance from the middle of `a` to the middle of `b`, in pixels. */
async function apart(a: Locator, b: Locator): Promise<number> {
  const [p, q] = [(await a.boundingBox())!, (await b.boundingBox())!];
  return Math.hypot(p.x + p.width / 2 - (q.x + q.width / 2), p.y + p.height / 2 - (q.y + q.height / 2));
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`in the ${mode}`, () => {
    test("a query counts its hits, goes to each and boxes it", async ({ page }) => {
      const { input, status, hit, canvas } = await open(page, mode);
      await expect(hit).toBeHidden();
      const fitted = await region(page);
      await input.fill("judge");
      await expect(status).toHaveText("1 of 10");
      // The view came to the first hit, near, and the box is over it.
      await expect(hit).toBeVisible();
      await expect.poll(async () => (await region(page)).width).toBeLessThan(fitted.width / 3);
      await expect.poll(() => apart(hit, canvas)).toBeLessThan(6);
      const first = await region(page);
      // The next one, and round past the last.
      await input.press("Enter");
      await expect(status).toHaveText("2 of 10");
      await expect.poll(async () => (await region(page)).y).not.toBe(first.y);
      await input.press("Shift+Enter");
      await expect(status).toHaveText("1 of 10");
      await input.press("Shift+Enter");
      await expect(status).toHaveText("10 of 10");
      await page.getByRole("button", { name: "Next match" }).click();
      await expect(status).toHaveText("1 of 10");
      // The view is centred on the first hit again (its size is the smallest
      // one the lines needed: the view does not zoom out between hits).
      const middle = (r: Region) => r.y + r.height / 2;
      await expect.poll(async () => middle(await region(page))).toBeCloseTo(middle(first), 3);
      // Escape clears the box and the hit.
      await input.press("Escape");
      await expect(input).toHaveValue("");
      await expect(status).toHaveText("");
      await expect(hit).toBeHidden();
    });

    test("matches as the PDF find does, and says when there is nothing", async ({ page }) => {
      const { input, status } = await open(page, mode);
      // Case, accents, spaces and punctuation do not count.
      for (const query of ["JUDGE", "júdge", "j-u d.ge"]) {
        await input.fill(query);
        await expect(status, query).toHaveText("1 of 10");
      }
      await input.fill("quartz judge");
      await expect(status).toHaveText("1 of 10");
      await input.fill("nothing like it");
      await expect(status).toHaveText("No match");
    });
  });
}

/** How much ink (pixels darker than the page) there is in a box of the page, in the canvas's picture. */
async function inkIn(canvas: Locator, box: { x: number; y: number; width: number; height: number }): Promise<number> {
  const at = (await canvas.boundingBox())!;
  const shot = decodePng(await canvas.screenshot({ animations: "disabled" }));
  let ink = 0;
  for (let y = Math.max(0, Math.floor(box.y - at.y)); y < Math.min(shot.height, Math.ceil(box.y - at.y + box.height)); y++)
    for (let x = Math.max(0, Math.floor(box.x - at.x)); x < Math.min(shot.width, Math.ceil(box.x - at.x + box.width)); x++) {
      const i = (y * shot.width + x) * 4;
      if (Math.max(shot.data[i]!, shot.data[i + 1]!, shot.data[i + 2]!) < 140) ink++;
    }
  return ink;
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(`the stroke font, in the ${mode}`, () => {
    test("text drawn as lines is found, and boxed where its lines are", async ({ page }) => {
      const { input, status, hit, canvas } = await open(page, mode);
      // Only the line in the stroke font "simplex.shx" has this word, twice (its name and its font).
      await input.fill("simplex");
      await expect(status).toHaveText("1 of 2");
      await expect(hit).toBeVisible();
      await expect.poll(() => apart(hit, canvas)).toBeLessThan(6);
      // The box is over drawn lines: the letters, not an empty place.
      await expect.poll(async () => inkIn(canvas, (await hit.boundingBox())!)).toBeGreaterThan(40);
      await input.press("Enter");
      await expect(status).toHaveText("2 of 2");
      await expect.poll(async () => inkIn(canvas, (await hit.boundingBox())!)).toBeGreaterThan(40);
    });

    test("text on a layer that is not shown is not found, and none is boxed", async ({ page }) => {
      const { input, status, hit } = await open(page, mode);
      await input.fill("judge");
      await expect(status).toHaveText("1 of 10");
      await expect(hit).toBeVisible();
      // The ten lines are on the layer TEXT: the user hides it, and the search follows.
      const layer = page.locator(".exav-viewer-layer", { hasText: /^TEXT$/ }).getByRole("checkbox");
      await layer.uncheck();
      await expect(status).toHaveText("No match");
      await expect(hit).toBeHidden();
      await layer.check();
      await expect(status).toHaveText("1 of 10");
      await expect(hit).toBeVisible();
    });
  });
}

test("the hit's box follows the drawing as it is moved", async ({ page }) => {
  const { input, hit, canvas } = await open(page, "page");
  await input.fill("judge");
  await expect.poll(() => apart(hit, canvas)).toBeLessThan(6);
  await canvas.focus();
  await page.keyboard.press("ArrowLeft");
  // The view moved 64 px to the right of the drawing: the hit with it.
  await expect.poll(() => apart(hit, canvas)).toBeGreaterThan(40);
  await page.keyboard.press("0");
  await expect(hit).toBeVisible();
});
