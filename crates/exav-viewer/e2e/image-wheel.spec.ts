// What a plain wheel does on an image, in the words the drawings and models
// use (`wheel`: "zoom", "pan" or "page"), in the page and in the sandboxed
// frame (`sandbox.options.image`). "page" leaves the wheel to the page: it is
// not taken, so it scrolls and its own listeners hear it.
import { expect, test, type Locator, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { openSample } from "./samples.js";

failOnViolations();

const IMAGE = ".exav-viewer-image";

/** The zoom's scale and the part of the picture in view (`controllers`). */
const view = (page: Page) =>
  page.evaluate(() => {
    const s = (window as unknown as { exavDemo: { session(): { controllers: { get(): { zoom: { get(): { scale: number } }; viewport: { get(): { region: unknown } | null } } } } } }).exavDemo.session();
    const c = s.controllers.get();
    return { scale: c.zoom.get().scale, region: JSON.stringify(c.viewport.get()?.region ?? null) };
  });

/** The demo's frame scrolls: a plain wheel the picture leaves alone moves it, as it would a host's page. */
const scrollable = (page: Page) =>
  page.evaluate(() => {
    const box = document.querySelector<HTMLElement>(".demo-frame")!;
    box.style.overflow = "auto";
    const tall = document.createElement("div");
    tall.style.height = "4000px";
    box.append(tall);
  });
const scrolled = (page: Page) => page.evaluate(() => document.querySelector(".demo-frame")!.scrollTop);

/** What a listener of a document sees of each wheel: whether something took it. `el` is an element of that document. */
const listen = (el: Locator) =>
  el.evaluate(() => {
    const seen: boolean[] = [];
    (window as unknown as { wheels: boolean[] }).wheels = seen;
    window.addEventListener("wheel", (e) => seen.push(e.defaultPrevented));
  });
const wheels = (el: Locator) => el.evaluate(() => (window as unknown as { wheels: boolean[] }).wheels);

async function open(page: Page, mode: "page" | "sandbox", wheel?: string): Promise<Locator> {
  await openSample(page, "landscape.png", { ...(mode === "page" && { mode }), ...(wheel && { wheel }) });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  const image = mode === "page" ? page.locator(`.demo-frame ${IMAGE}`) : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox").locator(IMAGE);
  await expect(image).toHaveCount(1);
  await scrollable(page);
  await listen(mode === "page" ? page.locator("body") : image);
  await image.hover();
  // The first fit settles.
  await expect.poll(async () => (await view(page)).region).not.toBe("null");
  return image;
}

for (const mode of ["page", "sandbox"] as const) {
  test.describe(mode, () => {
    test("a plain wheel zooms, pans, or is left to the page, as `wheel` says", async ({ page }) => {
      for (const wheel of [undefined, "zoom", "pan", "page"] as const) {
        const image = await open(page, mode, wheel);
        // Zoomed in first (a pinch, which every value takes): a picture that fits has no part out of view to move to.
        const fitted = await view(page);
        await page.keyboard.down("Control");
        await page.mouse.wheel(0, -300);
        await page.keyboard.up("Control");
        await expect.poll(async () => (await view(page)).scale, String(wheel)).toBeGreaterThan(fitted.scale);
        await page.waitForTimeout(300);
        const listener = mode === "page" ? page.locator("body") : image;
        const asked = (await wheels(listener)).length;
        // Whether something took each wheel since, as the page's own listener sees it.
        const taken = async () => (await wheels(listener)).slice(asked);
        const start = await view(page);
        await page.mouse.wheel(0, 300);
        if (wheel === "page") {
          await expect.poll(() => scrolled(page), String(wheel)).toBeGreaterThan(0);
          expect(await taken(), "the page hears it, untaken").toEqual([false]);
          await page.waitForTimeout(500);
          expect(await view(page), "the picture stays").toEqual(start);
          continue;
        }
        await expect.poll(async () => (await view(page)).region, String(wheel)).not.toBe(start.region);
        const now = await view(page);
        if (wheel === "pan") expect(now.scale, "pan keeps the size").toBeCloseTo(start.scale, 6);
        else expect(now.scale, "zoom changes the size").not.toBeCloseTo(start.scale, 6);
        expect(await taken(), String(wheel)).toEqual([true]);
        expect(await scrolled(page), String(wheel)).toBe(0);
      }
    });

    test("Ctrl and the wheel, a trackpad pinch, zoom whatever the option, and the page does not scroll", async ({ page }) => {
      for (const wheel of ["pan", "page"] as const) {
        const image = await open(page, mode, wheel);
        const start = await view(page);
        await page.keyboard.down("Control");
        await page.mouse.wheel(0, -300);
        await page.keyboard.up("Control");
        await expect.poll(async () => (await view(page)).scale, wheel).not.toBeCloseTo(start.scale, 6);
        expect(await wheels(mode === "page" ? page.locator("body") : image), wheel).toEqual([true]);
        expect(await scrolled(page), wheel).toBe(0);
      }
    });
  });
}
