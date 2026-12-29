// What the 3D and CAD canvases offer beyond the pointer: an accessible name,
// the keyboard (arrows, + and -, 0), a focus ring, no motion when the user
// asks for none. And what the model canvas costs: it is drawn when something
// changed, not at every frame. In the page: the WebGL calls and the viewport
// are read from the page's own scripts.
import { expect, test, type Locator, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";
import { decodePng, difference } from "./pixels.js";
import { openSample } from "./samples.js";
import { needsWebGL } from "./webgl.js";

declare global {
  interface Window {
    glDraws: number;
  }
}

failOnViolations();
needsWebGL();

test.beforeEach(async ({ page }) => {
  // Every draw call of every WebGL context of the page.
  await page.addInitScript(() => {
    window.glDraws = 0;
    for (const proto of [WebGLRenderingContext.prototype, WebGL2RenderingContext.prototype] as unknown as Record<string, unknown>[]) {
      for (const name of ["drawElements", "drawArrays", "drawElementsInstanced", "drawArraysInstanced"]) {
        const real = proto[name];
        if (typeof real !== "function") continue;
        proto[name] = function (this: unknown, ...a: unknown[]) {
          window.glDraws++;
          return real.apply(this, a);
        };
      }
    }
  });
});

const canvasOf = (page: Page, css: string) => page.locator(`.demo-frame ${css}`);

async function open(page: Page, name: string, css: string, params: Record<string, string> = {}): Promise<Locator> {
  await openSample(page, name, { mode: "page", ...params });
  await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
  const canvas = canvasOf(page, css);
  await expect(canvas).toHaveCount(1);
  return canvas;
}

/** The camera, or the part of the drawing, in view (`controllers.viewport`). */
const region = (page: Page) =>
  page.evaluate(() => {
    const s = (window as unknown as { exavDemo: { session(): { controllers: { get(): { viewport: { get(): { region: unknown } | null } } } } } }).exavDemo.session();
    return s.controllers.get().viewport.get()?.region ?? null;
  });

/** A camera (`position`, `target`...) or a rectangle of a drawing. */
interface Region {
  width?: number;
  position?: number[];
  target?: number[];
}

/** Every number in `value`, in a fixed order. */
const numbers = (value: unknown): number[] =>
  typeof value === "number" ? [value] : value && typeof value === "object" ? Object.keys(value).sort().flatMap((k) => numbers((value as Record<string, unknown>)[k])) : [];

const MODEL = ".exav-viewer-model-canvas";
const CAD = ".exav-viewer-cad-canvas";

/** [file, canvas, what the canvas is called]. */
const CANVASES = [
  ["house.stl", MODEL, "house.stl (STL)"],
  ["house.glb", MODEL, "house.glb (glTF)"],
  ["house.ifc", MODEL, "house.ifc (IFC)"],
  ["plan.dxf", CAD, "plan.dxf (CAD)"],
] as const;

test.describe("a name, and a way in for the keyboard", () => {
  for (const mode of ["page", "sandbox"] as const) {
    for (const [file, css, label] of CANVASES) {
      test(`${file} (${mode}): the canvas has a name, takes the focus and shows it`, async ({ page }) => {
        await openSample(page, file, mode === "page" ? { mode } : {});
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        const canvas = mode === "page" ? canvasOf(page, css) : page.frameLocator(".demo-frame iframe.exav-viewer-sandbox").locator(css);
        await expect(canvas).toHaveAttribute("aria-label", label);
        await expect(canvas).toHaveAttribute("tabindex", "0");
        await canvas.focus();
        // A key makes the focus one the browser draws a ring for.
        await page.keyboard.press("Shift");
        await expect.poll(() => canvas.evaluate((e) => [e.matches(":focus-visible"), getComputedStyle(e).outlineStyle, getComputedStyle(e).outlineWidth])).toEqual([true, "solid", "2px"]);
      });
    }
  }
});

test.describe("the keyboard moves the view", () => {
  for (const [file, css] of CANVASES) {
    test(`${file}: arrows, + and -, 0`, async ({ page }) => {
      const canvas = await open(page, file, css);
      // What the page's own listeners (a dialog's arrows) see of each key.
      await page.evaluate(() => {
        const seen: [string, boolean][] = [];
        (window as unknown as { seen: typeof seen }).seen = seen;
        window.addEventListener("keydown", (e) => seen.push([e.key, e.defaultPrevented]));
      });
      const seen = () => page.evaluate(() => (window as unknown as { seen: [string, boolean][] }).seen.filter(([k]) => k !== "Shift" && k !== "Control"));
      await canvas.focus();
      // The first layout of the page settles (the canvas's shape is in the camera).
      let before = "";
      await expect
        .poll(async () => {
          const now = JSON.stringify(await region(page));
          const same = now === before;
          before = now;
          await page.waitForTimeout(300);
          return same;
        })
        .toBe(true);
      const start = (await region(page)) as Region;
      const moved = async (key: string) => {
        const before = JSON.stringify(await region(page));
        await page.keyboard.press(key);
        await expect.poll(async () => JSON.stringify(await region(page))).not.toBe(before);
      };
      const size = async () => {
        const r = (await region(page)) as Region;
        // A drawing: the part of it in view; a model: how far the camera is.
        return r.width ?? Math.hypot(...r.position!.map((v, i) => v - r.target![i]!));
      };

      await moved("ArrowRight");
      await moved("ArrowUp");
      await moved("Shift+ArrowLeft");
      const near = await size();
      await moved("+");
      await expect.poll(size).toBeLessThan(near);
      await moved("-");
      await moved("-");
      await expect.poll(size).toBeGreaterThan(near);
      await moved("0");
      // Back where it opened.
      await expect.poll(async () => numbers(await region(page)).map((v, i) => Math.abs(v - numbers(start)[i]!))).toEqual(numbers(start).map(() => expect.closeTo(0, 5)));

      // Every one was taken by the canvas: nothing else acts on it.
      expect(await seen()).toEqual(["ArrowRight", "ArrowUp", "ArrowLeft", "+", "-", "-", "0"].map((k) => [k, true]));
      // A key with the browser's modifier is left to it.
      await page.keyboard.press("Control+0");
      expect((await seen()).at(-1)).toEqual(["0", false]);
    });
  }
});

/** What the page's own listeners see of each key: [key, whether something took it]. */
async function listen(page: Page): Promise<() => Promise<[string, boolean][]>> {
  await page.evaluate(() => {
    const seen: [string, boolean][] = [];
    (window as unknown as { seen: typeof seen }).seen = seen;
    window.addEventListener("keydown", (e) => seen.push([e.key, e.defaultPrevented]));
  });
  return () => page.evaluate(() => (window as unknown as { seen: [string, boolean][] }).seen.filter(([k]) => k !== "Shift"));
}

test.describe("arrowKeys: vertical leaves Left and Right to the page", () => {
  for (const [file, css] of CANVASES) {
    test(`${file} (page): Left and Right reach the page and move nothing; the rest stays with the canvas`, async ({ page }) => {
      const canvas = await open(page, file, css, { arrowKeys: "vertical" });
      const seen = await listen(page);
      await canvas.focus();
      // The first layout of the page settles (the canvas's shape is in the camera).
      let before = "";
      await expect
        .poll(async () => {
          const now = JSON.stringify(await region(page));
          const same = now === before;
          before = now;
          await page.waitForTimeout(300);
          return same;
        })
        .toBe(true);
      const start = JSON.stringify(await region(page));
      await page.keyboard.press("ArrowRight");
      await page.keyboard.press("ArrowLeft");
      // Up is taken by the canvas: the view moves, so the view would have moved for Left and Right too.
      await page.keyboard.press("ArrowUp");
      await expect.poll(async () => JSON.stringify(await region(page))).not.toBe(start);
      expect(await seen()).toEqual([
        ["ArrowRight", false],
        ["ArrowLeft", false],
        ["ArrowUp", true],
      ]);
      // Left and Right did not move it: undone by Down alone.
      await page.keyboard.press("ArrowDown");
      await expect.poll(async () => numbers(await region(page)).map((v, i) => Math.abs(v - numbers(JSON.parse(start))[i]!))).toEqual(numbers(JSON.parse(start)).map(() => expect.closeTo(0, 5)));
      // Shift and an arrow, + and -, 0 stay with the canvas.
      await page.keyboard.press("Shift+ArrowLeft");
      await page.keyboard.press("+");
      await page.keyboard.press("-");
      await page.keyboard.press("0");
      expect((await seen()).slice(4)).toEqual([
        ["ArrowLeft", true],
        ["+", true],
        ["-", true],
        ["0", true],
      ]);
    });
  }

  for (const [file, css] of CANVASES) {
    test(`${file} (sandbox): only Left and Right come out of the frame`, async ({ page }) => {
      for (const [arrowKeys, comes] of [
        ["vertical", true],
        ["all", false],
      ] as const) {
        await openSample(page, file, { arrowKeys });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        const canvas = page.frameLocator(".demo-frame iframe.exav-viewer-sandbox").locator(css);
        await expect(canvas).toHaveCount(1);
        const seen = await listen(page);
        await canvas.focus();
        await page.keyboard.press("ArrowRight");
        await page.keyboard.press("ArrowUp");
        await page.keyboard.press("Shift+ArrowLeft");
        // A key the canvas does not use, which the frame always hands back: the ones before it have been decided.
        await page.keyboard.press("PageDown");
        await expect.poll(async () => (await seen()).some(([k]) => k === "PageDown")).toBe(true);
        expect((await seen()).map(([k]) => k), arrowKeys).toEqual(comes ? ["ArrowRight", "PageDown"] : ["PageDown"]);
      }
    });
  }
});

/** How far the view is: the width of the part of a drawing in view, or the camera's distance to its target. */
const extent = (r: Region) => r.width ?? Math.hypot(...r.position!.map((v, i) => v - r.target![i]!));

/** Waits until the first layout of the page has settled (the canvas's shape is in the camera). */
async function still(page: Page): Promise<Region> {
  let before = "";
  await expect
    .poll(async () => {
      const now = JSON.stringify(await region(page));
      const same = now === before;
      before = now;
      await page.waitForTimeout(300);
      return same;
    })
    .toBe(true);
  return (await region(page)) as Region;
}

/** The demo's frame scrolls: a plain wheel the canvas leaves alone moves it, as it would a host's page. */
const scrollable = (page: Page) =>
  page.evaluate(() => {
    const box = document.querySelector<HTMLElement>(".demo-frame")!;
    box.style.overflow = "auto";
    const tall = document.createElement("div");
    tall.style.height = "4000px";
    box.append(tall);
  });
const scrolled = (page: Page) => page.evaluate(() => document.querySelector(".demo-frame")!.scrollTop);

/**
 * What a listener of a document sees of each wheel: whether something took it. `el` is an element of
 * the document: the page's `body`, or the canvas, in the frame.
 */
const listenWheel = (el: Locator) =>
  el.evaluate(() => {
    const seen: boolean[] = [];
    (window as unknown as { wheels: boolean[] }).wheels = seen;
    window.addEventListener("wheel", (e) => seen.push(e.defaultPrevented));
  });
const wheels = (el: Locator) => el.evaluate(() => (window as unknown as { wheels: boolean[] }).wheels);

test.describe("wheel: what a plain wheel does on a canvas", () => {
  for (const [file, css] of CANVASES) {
    test(`${file} (page): zoom, pan or page`, async ({ page }) => {
      // The default is today's: the wheel zooms and the page does not scroll.
      for (const wheel of [undefined, "zoom", "pan", "page"] as const) {
        const canvas = await open(page, file, css, wheel ? { wheel } : {});
        await scrollable(page);
        await listenWheel(page.locator("body"));
        const start = await still(page);
        await canvas.hover();
        await page.mouse.wheel(0, 300);
        if (wheel === "page") {
          await expect.poll(() => scrolled(page), wheel).toBeGreaterThan(0);
          expect(await wheels(page.locator("body"))).toEqual([false]);
          // And the view stayed.
          await page.waitForTimeout(500);
          expect(await region(page)).toEqual(start);
          continue;
        }
        await expect.poll(async () => JSON.stringify(await region(page)), wheel).not.toBe(JSON.stringify(start));
        const now = (await region(page)) as Region;
        if (wheel === "pan") expect(extent(now), "pan keeps the size").toBeCloseTo(extent(start), 4);
        else expect(extent(now), "zoom changes the size").not.toBeCloseTo(extent(start), 4);
        expect(await wheels(page.locator("body")), String(wheel)).toEqual([true]);
        expect(await scrolled(page), String(wheel)).toBe(0);
      }
    });

    test(`${file} (page): Ctrl and the wheel, a trackpad pinch, zooms whatever the option`, async ({ page }) => {
      for (const wheel of ["pan", "page"] as const) {
        const canvas = await open(page, file, css, { wheel });
        await scrollable(page);
        await listenWheel(page.locator("body"));
        const start = await still(page);
        await canvas.hover();
        await page.keyboard.down("Control");
        await page.mouse.wheel(0, -300);
        await page.keyboard.up("Control");
        await expect.poll(async () => extent((await region(page)) as Region), wheel).not.toBeCloseTo(extent(start), 4);
        expect(await wheels(page.locator("body")), wheel).toEqual([true]);
        expect(await scrolled(page), wheel).toBe(0);
      }
    });

    test(`${file} (sandbox): the option reaches the frame`, async ({ page }) => {
      for (const wheel of ["zoom", "pan", "page"] as const) {
        await openSample(page, file, { wheel });
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        const canvas = page.frameLocator(".demo-frame iframe.exav-viewer-sandbox").locator(css);
        await expect(canvas).toHaveCount(1);
        await scrollable(page);
        await listenWheel(canvas);
        await canvas.hover();
        // A sideways wheel zooms nothing: it is a pan, which moves the picture, or it is nothing.
        await page.waitForTimeout(500);
        const shot = async () => decodePng(await canvas.screenshot({ animations: "disabled" }));
        const before = await shot();
        await page.mouse.wheel(300, 0);
        if (wheel === "pan") await expect.poll(async () => difference(before, await shot()), wheel).toBeGreaterThan(0);
        else {
          await page.waitForTimeout(500);
          expect(difference(before, await shot()), wheel).toBe(0);
        }
        await page.mouse.wheel(0, 300);
        await expect.poll(() => wheels(canvas), wheel).toHaveLength(2);
        expect(await wheels(canvas), wheel).toEqual([wheel !== "page", wheel !== "page"]);
        // A wheel the frame leaves alone scrolls the page that holds it.
        if (wheel === "page") await expect.poll(() => scrolled(page), wheel).toBeGreaterThan(0);
        else expect(await scrolled(page), wheel).toBe(0);
      }
    });
  }
});

test.describe("keyboard: false takes no key", () => {
  for (const [file, css, label] of CANVASES) {
    test(`${file} (page): the keys stay with the page, and the canvas is no tab stop`, async ({ page }) => {
      const canvas = await open(page, file, css, { keyboard: "off" });
      await expect(canvas).toHaveAttribute("aria-label", label);
      await expect(canvas).not.toHaveAttribute("tabindex", /.*/);
      const start = await still(page);
      const seen = await listen(page);
      // It takes no focus: not by a click, not by a script.
      await canvas.click();
      await canvas.focus();
      expect(await canvas.evaluate((e) => e === document.activeElement)).toBe(false);
      for (const key of ["ArrowRight", "ArrowUp", "Shift+ArrowLeft", "+", "-", "0"]) await page.keyboard.press(key);
      expect(await seen()).toEqual(["ArrowRight", "ArrowUp", "ArrowLeft", "+", "-", "0"].map((k) => [k, false]));
      await page.waitForTimeout(500);
      expect(await region(page)).toEqual(start);
      // A canvas the host made focusable takes none either.
      await canvas.evaluate((e) => {
        e.tabIndex = 0;
        e.focus();
      });
      await page.keyboard.press("ArrowLeft");
      await page.keyboard.press("+");
      expect((await seen()).slice(6)).toEqual([
        ["ArrowLeft", false],
        ["+", false],
      ]);
      await page.waitForTimeout(500);
      expect(await region(page)).toEqual(start);
      // The pointer and the wheel are as before.
      await page.mouse.wheel(0, -300);
      await expect.poll(async () => JSON.stringify(await region(page))).not.toBe(JSON.stringify(start));
    });

    test(`${file} (sandbox): the frame hands back Up as well, which the canvas does not take`, async ({ page }) => {
      // With the keyboard on, the canvas takes the arrows and only PageDown, which it does not use, comes out.
      for (const [keyboard, comes] of [
        ["off", ["ArrowRight", "ArrowUp", "PageDown"]],
        [undefined, ["PageDown"]],
      ] as const) {
        await openSample(page, file, keyboard ? { keyboard } : {});
        await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
        const canvas = page.frameLocator(".demo-frame iframe.exav-viewer-sandbox").locator(css);
        await expect(canvas).toHaveCount(1);
        if (keyboard) await expect(canvas).not.toHaveAttribute("tabindex", /.*/);
        else await expect(canvas).toHaveAttribute("tabindex", "0");
        const seen = await listen(page);
        // Into the frame: the canvas does not take the focus, the frame's document does.
        await canvas.click();
        await canvas.focus();
        await page.keyboard.press("ArrowRight");
        await page.keyboard.press("ArrowUp");
        await page.keyboard.press("PageDown");
        await expect.poll(async () => (await seen()).some(([k]) => k === "PageDown")).toBe(true);
        expect((await seen()).map(([k]) => k), String(keyboard)).toEqual(comes);
      }
    });
  }
});

test("a model that nobody touches is not drawn again, and one that is touched is", async ({ page }) => {
  for (const file of ["house.stl", "house.ifc"]) {
    const canvas = await open(page, file, MODEL);
    const draws = () => page.evaluate(() => window.glDraws);
    // Until the first frames are done.
    let last = -1;
    await expect
      .poll(async () => {
        const now = await draws();
        const quiet = now === last;
        last = now;
        await page.waitForTimeout(300);
        return quiet;
      })
      .toBe(true);
    const idle = await draws();
    await page.waitForTimeout(1500);
    expect(await draws(), `${file} idle`).toBe(idle);
    // The count is alive: the wheel moves the view and it is drawn.
    await canvas.hover();
    await page.mouse.wheel(0, -200);
    await expect.poll(draws).toBeGreaterThan(idle);
  }
});

test("a model does not coast on after the pointer is let go when the user asks for no motion", async ({ page }) => {
  const settle = async (canvas: Locator) => decodePng(await canvas.screenshot({ animations: "disabled" }));
  for (const [motion, moves] of [
    ["reduce", false],
    ["no-preference", true],
  ] as const) {
    await page.emulateMedia({ reducedMotion: motion });
    const canvas = await open(page, "house.stl", MODEL);
    await page.waitForTimeout(500);
    const box = (await canvas.boundingBox())!;
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width / 2 + 150, box.y + box.height / 2 - 30, { steps: 6 });
    await page.mouse.up();
    // The last frame of the drag, then nothing more unless the controls coast.
    await page.waitForTimeout(400);
    const first = await settle(canvas);
    await page.waitForTimeout(600);
    const second = await settle(canvas);
    const changed = difference(first, second) > 0;
    expect(changed, `reduced motion: ${motion}`).toBe(moves);
  }
});
