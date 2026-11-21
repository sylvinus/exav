// What the side panel says of an STL, OBJ, PLY or glTF part: its size, surface,
// volume and edges, as the reader measured them (exav-render's `Stats`), in
// the page and in the sandboxed frame, whose figures cross its protocol.
// The samples: the demo's house (two pieces, a roof on a box, so the surface
// is not a closed solid) and an icosphere (closed).
import { fileURLToPath } from "node:url";

import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { openSample } from "./samples.js";
import { needsWebGL } from "./webgl.js";

failOnViolations();
needsWebGL();

const MODELS = fileURLToPath(new URL("../demo/examples/files/models/", import.meta.url));

/** What the panel shows once the figures are in, as one line of text. */
async function panel(page: Page): Promise<string> {
  await expect(page.locator(".exav-viewer-rails")).toContainText(/Pieces\s*\d/);
  return (await page.locator(".exav-viewer-rails").innerText()).replace(/\s+/g, " ");
}

declare global {
  interface Window {
    releaseFigures: () => void;
  }
}

/**
 * The model engine's worker is made to hold the request for the figures until
 * `releaseFigures()` ("hold"), or to fail as a trapped worker does ("fail").
 * The request for the model itself goes through.
 */
async function meddleWithFigures(page: Page, what: "hold" | "fail"): Promise<void> {
  await page.addInitScript((what) => {
    const held: (() => void)[] = [];
    window.releaseFigures = () => held.splice(0).forEach((send) => send());
    const Native = window.Worker;
    window.Worker = class extends Native {
      constructor(url: string | URL, options?: WorkerOptions) {
        super(url, options);
        if (!String(url).includes("model.worker")) return;
        const post = this.postMessage.bind(this) as (m: unknown, t?: Transferable[]) => void;
        this.postMessage = (message: unknown, transfer?: Transferable[] | StructuredSerializeOptions) => {
          const figures = typeof message === "object" && message !== null && "request" in message && typeof message.request === "object" && message.request !== null && "measure" in message.request;
          if (!figures) return post(message, Array.isArray(transfer) ? transfer : undefined);
          if (what === "hold") held.push(() => post(message));
          else setTimeout(() => this.dispatchEvent(new ErrorEvent("error", { message: "the engine trapped" })), 0);
        };
      }
    };
  }, what);
}

test.describe("the figures come after the model", () => {
  test("the model is shown, with its size, while the figures are being made, and they arrive", async ({ page }) => {
    await meddleWithFigures(page, "hold");
    await openSample(page, "house.stl", { mode: "page" });
    // The first picture, and what is known without the figures, while the engine has not been asked for them yet.
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    await expect(page.locator(".demo-frame .exav-viewer-model-canvas")).toBeVisible();
    const rails = page.locator(".exav-viewer-rails");
    await expect(rails).toContainText("60 × 30 × 40 mm");
    await expect(rails).toContainText("Measuring the part…");
    await expect(rails).not.toContainText("Pieces");
    await page.waitForTimeout(500);
    await expect(rails).toContainText("Measuring the part…");
    // The engine is asked: the figures arrive, and the waiting goes.
    await page.evaluate(() => window.releaseFigures());
    await expect(rails).toContainText(/Pieces\s*2/);
    await expect(rails).not.toContainText("Measuring the part…");
  });

  test("a failed measure leaves the model shown, and the panel says the figures are not available", async ({ page }) => {
    await meddleWithFigures(page, "fail");
    await openSample(page, "house.stl", { mode: "page" });
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    const rails = page.locator(".exav-viewer-rails");
    await expect(rails).toContainText("The figures of the part are not available.");
    await expect(rails).toContainText("60 × 30 × 40 mm");
    await expect(rails).not.toContainText("Measuring the part…");
    await expect(rails).not.toContainText("Volume");
    await expect(page.locator(".demo-frame .exav-viewer-model-canvas")).toBeVisible();
  });
});

for (const mode of ["page", "sandbox"] as const) {
  const params = (more: Record<string, string> = {}) => ({ ...(mode === "page" && { mode }), ...more });

  test.describe(`in the ${mode}`, () => {
    test("an STL has its size in millimetres, and no volume where the surface is not closed", async ({ page }) => {
      await openSample(page, "house.stl", params());
      await expect(page.locator(".exav-viewer-rails")).toContainText("60 × 30 × 40 mm");
      await expect(page.locator(".exav-viewer-rail-title")).toHaveText("Part");
      const text = await panel(page);
      expect(text).toContain("10,000 mm²");
      expect(text).toContain("Not given: the surface is not a closed solid.");
      expect(text).toContain("4 edges shared by more than two facets");
      expect(text).toContain("STL files state no unit: sizes are read as millimetres");
      expect(text).not.toContain("mm³");
    });

    test("a point cloud has its size and its points, and no triangles to count or figures to wait for", async ({ page }) => {
      await openSample(page, "cloud.ply", params());
      const rails = page.locator(".exav-viewer-rails");
      await expect(rails).toContainText(/Points drawn\s*1,600/);
      await expect(rails).toContainText(/Size\s*39 × /);
      await expect(rails).not.toContainText("Triangles");
      await expect(rails).not.toContainText("Measuring");
    });

    test("an OBJ has its figures with no unit, and says so", async ({ page }) => {
      await openSample(page, "house.obj", params());
      await expect(page.locator(".exav-viewer-rails")).toContainText("60 × 40 × 30");
      const text = await panel(page);
      expect(text).toContain("This file states no unit: the figures have none.");
      expect(text).not.toMatch(/\d mm|\d m\b/);
    });

    test("a closed PLY has its volume", async ({ page }) => {
      await page.goto(`./?${new URLSearchParams({ lang: "en", ...params() })}`);
      await page.getByTestId("file-input").setInputFiles(`${MODELS}icosphere-ascii.ply`);
      await expect(page.locator(".exav-viewer-rails")).toContainText("Closed surface");
      const text = await panel(page);
      // A sphere of radius 1 is 4.19; its 320 facets hold 4.047.
      expect(text).toContain("Volume 4.047");
      expect(text).toContain("2 × 2 × 2");
    });

    test("a glTF is in metres, from its specification, and does not say it states no unit", async ({ page }) => {
      await openSample(page, "house.glb", params());
      await expect(page.locator(".exav-viewer-rails")).toContainText(/\d m\b/);
      expect(await panel(page)).not.toContain("states no unit");
    });

    test("a file read in part says the figures are those of the part read", async ({ page }) => {
      // The demo gives its model options to the engines in the page only.
      test.skip(mode === "sandbox", "the sandboxed frame is not given maxTriangles by the demo");
      await openSample(page, "house.stl", params({ maxTriangles: "10" }));
      await expect(page.locator(".exav-viewer-rails")).toContainText("Figures of the part read");
      await expect(page.locator(".exav-viewer-figures dd").last()).toHaveText("10");
    });
  });
}
