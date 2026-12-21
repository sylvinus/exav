// What a session leaves behind once the next file replaces it. A browser
// holds about sixteen WebGL contexts and then starts dropping the oldest, and
// a worker nobody terminates keeps its wasm memory: walking a folder of
// drawings with the arrow keys must not accumulate either.
import { expect, test, type Page } from "@playwright/test";

import { openSample, pick } from "./samples.js";
import { needsWebGL } from "./webgl.js";

needsWebGL();

declare global {
  interface Window {
    live: () => { workers: number; contexts: number };
    built: () => number;
  }
}

test.beforeEach(async ({ page }) => {
  // Counted from outside the package: every worker built and not yet
  // terminated, and every WebGL context not yet lost.
  await page.addInitScript(() => {
    const workers = new Set<Worker>();
    let built = 0;
    const Native = window.Worker;
    window.Worker = class extends Native {
      constructor(url: string | URL, options?: WorkerOptions) {
        super(url, options);
        workers.add(this);
        built++;
      }
      override terminate() {
        workers.delete(this);
        super.terminate();
      }
    };
    const contexts: (WebGLRenderingContext | WebGL2RenderingContext)[] = [];
    const getContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement, type: string, ...rest: unknown[]) {
      const context = (getContext as (...a: unknown[]) => unknown).call(this, type, ...rest);
      if (context && (type === "webgl" || type === "webgl2")) contexts.push(context as WebGL2RenderingContext);
      return context;
    } as typeof getContext;
    window.live = () => ({ workers: workers.size, contexts: contexts.filter((c) => !c.isContextLost()).length });
    window.built = () => built;
  });
});

async function show(page: Page, button: RegExp) {
  await page.getByRole("button", { name: button }).first().click();
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
}

const ROUND = [/plan\.dwg/, /house\.stl/, /plan\.dxf/, /house\.ifc/, /landscape\.tif/];

test("walking through drawings and models leaves one context and no stray worker", async ({ page }) => {
  test.setTimeout(240_000);
  // The engines in the page: in the sandboxed frame, a file's workers and
  // contexts go with its frame (frame.spec.ts).
  await openSample(page, "report.pdf", { mode: "page" });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  // Opened by the user, the files are listed in the sidebar, one button each.
  await pick(page, "plan.dwg", "house.stl", "plan.dxf", "house.ifc", "landscape.tif", "report.pdf");
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");

  // One round first: each engine's lasting pieces (pdf.js's worker, which
  // every PDF shares) are then in place.
  for (const b of ROUND) await show(page, b);
  await show(page, /report\.pdf/);
  const after1 = await page.evaluate(() => window.live());
  // A PDF has no WebGL; the drawings and models before it gave theirs back.
  expect(after1.contexts).toBe(0);

  for (let i = 0; i < 4; i++) for (const b of ROUND) await show(page, b);
  await show(page, /plan\.dwg/);
  const during = await page.evaluate(() => window.live());
  expect(during.contexts).toBe(1);
  await show(page, /report\.pdf/);
  const after5 = await page.evaluate(() => window.live());
  expect(after5).toEqual(after1);
});

test("an IFC model reads in one engine, stopped once the model is shown, and keeps its file in another while it is open, to say what the file holds of what is tapped", async ({ page }) => {
  await openSample(page, "report.pdf", { mode: "page" });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  await pick(page, "props.ifc", "house.stl", "report.pdf");
  await show(page, /report\.pdf/);
  const before = await page.evaluate(() => window.live());
  const built = () => page.evaluate(() => window.built());

  // An STL: its one engine reads it and measures it, whatever else a file's
  // opening makes (its detection).
  const stl = await built();
  await show(page, /house\.stl/);
  const forAnStl = (await built()) - stl;
  await show(page, /report\.pdf/);

  const ifc = await built();
  await show(page, /props\.ifc/);
  // Tapped, the slab is asked about: the engine that opened the file answers.
  await page.locator(".demo-frame .exav-viewer-model-canvas").click();
  await expect(page.locator(".exav-viewer-rail-section", { hasText: "Element" })).toContainText("Pset_SlabCommon");
  // One engine more than for an STL was made: the one that read the file, and
  // the one that holds it. Only the second is left.
  expect((await built()) - ifc).toBe(forAnStl + 1);
  expect((await page.evaluate(() => window.live())).workers).toBe(before.workers + 1);

  // The next file replaces it: the engine, with the file it keeps, is stopped.
  await show(page, /house\.stl/);
  await show(page, /report\.pdf/);
  expect(await page.evaluate(() => window.live())).toEqual(before);
});
