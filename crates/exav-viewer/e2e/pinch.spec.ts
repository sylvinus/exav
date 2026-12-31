// Two-finger zoom, as a phone sends it: the point under the fingers stays
// under them, and what is there grows by the ratio the fingers spread. Each
// test pinches about a feature of a sample whose colour is known (the sun of
// the landscape, the blue rule of the report, the column of the plan) and
// finds it again in the picture afterwards.
import { expect, test, type Locator, type Page } from "@playwright/test";

import { decodePng, find } from "./pixels.js";
import { laidOut, openSample } from "./samples.js";
import { skipWithoutWebGL } from "./webgl.js";

test.use({ hasTouch: true });

type Test = (r: number, g: number, b: number) => boolean;
const SUN: Test = (r, g, b) => r > 235 && g > 185 && g < 215 && b < 100;
const RULE: Test = (r, g, b) => r < 90 && g > 80 && g < 130 && b > 180;
const COLUMN: Test = (r, g, b) => r < 160 && g < 160 && b < 160;

async function open(page: Page, name: string) {
  await skipWithoutWebGL(page, name);
  // The engines in the page, whose elements the tests read.
  await openSample(page, name, { mode: "page" });
  await laidOut(page, name);
  await page.waitForTimeout(500);
}

/**
 * Stops the page's clock: its timers and animation frames then come when the
 * test advances it, however slow the machine is.
 */
async function stopClock(page: Page) {
  await page.clock.install();
  await page.clock.pauseAt(Date.now() + 60_000);
  // What was asked for before is drawn.
  await page.clock.runFor(1000);
}

/**
 * The feature's box, in page coordinates. Waited for: a PDF is `ready` before
 * its first page is drawn, and a slow machine takes its time.
 */
async function locate(frame: Locator, test: Test) {
  const at = (await frame.boundingBox())!;
  // Without the zoom buttons, which sit over its corner.
  const tools = frame.page().locator(".exav-viewer-tools");
  const hide = (v: string) => tools.evaluateAll((els, value) => els.forEach((e) => ((e as HTMLElement).style.visibility = value)), v);
  const until = Date.now() + 15_000;
  let box: ReturnType<typeof find>["box"] = null;
  for (;;) {
    await hide("hidden");
    const shot = await frame.screenshot();
    await hide("");
    box = find(decodePng(shot), test).box;
    if (box || Date.now() > until) break;
    await frame.page().waitForTimeout(250);
  }
  if (!box) throw new Error("feature not on screen");
  const x = at.x + box.minX;
  const y = at.y + box.minY;
  return { x, y, cx: x + box.width / 2, cy: y + box.height / 2, width: box.width, height: box.height };
}

/**
 * Two fingers on either side of (cx, cy), spreading from `from` to `to` px
 * apart. Chromium's are real, sent through the DevTools protocol; the other
 * engines have no way to send two fingers, so the same sequence is dispatched
 * from the page as the events a touch screen makes: the pointer events, then
 * the touch ones.
 */
async function pinch(page: Page, cx: number, cy: number, from: number, to: number) {
  if (page.context().browser()?.browserType().name() !== "chromium") {
    await page.evaluate(
      async ({ cx, cy, from, to }) => {
        const finger = (d: number) => [
          { id: 0, x: cx - d / 2, y: cy },
          { id: 1, x: cx + d / 2, y: cy },
        ];
        const targets = finger(from).map((f) => document.elementFromPoint(f.x, f.y)!);
        const touch = (f: { id: number; x: number; y: number }) => {
          const target = targets[f.id]!;
          try {
            return new Touch({ identifier: f.id, target, clientX: f.x, clientY: f.y, pageX: f.x + scrollX, pageY: f.y + scrollY, screenX: f.x, screenY: f.y });
          } catch {
            // WebKit has no constructor for it.
            return (document as unknown as { createTouch(...a: unknown[]): Touch }).createTouch(window, target, f.id, f.x + scrollX, f.y + scrollY, f.x, f.y);
          }
        };
        // WebKit takes its own list in the event's init, Firefox either.
        const lists = document as unknown as { createTouchList?(...t: Touch[]): TouchList };
        const list = (ts: Touch[]) => (lists.createTouchList ? lists.createTouchList(...ts) : ts);
        const pointer = (type: string, f: { id: number; x: number; y: number }) =>
          targets[f.id]!.dispatchEvent(new PointerEvent(type, { pointerId: f.id + 1, pointerType: "touch", isPrimary: f.id === 0, clientX: f.x, clientY: f.y, button: 0, buttons: type === "pointerup" ? 0 : 1, bubbles: true, cancelable: true }));
        // One event for all the fingers that changed, to the target of the first.
        const touchEvent = (type: string, all: { id: number; x: number; y: number }[], changed: { id: number; x: number; y: number }[]) => {
          const target = targets[changed[0]!.id]!;
          target.dispatchEvent(
            new TouchEvent(type, {
              touches: list(all.map(touch)) as never,
              targetTouches: list(all.filter((a) => targets[a.id] === target).map(touch)) as never,
              changedTouches: list(changed.map(touch)) as never,
              bubbles: true,
              cancelable: true,
            }),
          );
        };
        // A pointer that was never down cannot be captured: the engines under test take it as a no-op.
        const capture = Element.prototype.setPointerCapture;
        Element.prototype.setPointerCapture = () => {};
        try {
          let now = finger(from);
          // One finger down, then the other, as a screen reports them.
          for (const [i, f] of now.entries()) {
            pointer("pointerdown", f);
            touchEvent("touchstart", now.slice(0, i + 1), [f]);
          }
          for (let i = 1; i <= 10; i++) {
            now = finger(from + ((to - from) * i) / 10);
            for (const f of now) pointer("pointermove", f);
            touchEvent("touchmove", now, now);
            await new Promise((r) => setTimeout(r, 16));
          }
          for (const [i, f] of now.entries()) {
            pointer("pointerup", f);
            touchEvent("touchend", now.slice(i + 1), [f]);
          }
        } finally {
          Element.prototype.setPointerCapture = capture;
        }
      },
      { cx, cy, from, to },
    );
    return;
  }
  const cdp = await page.context().newCDPSession(page);
  const fingers = (d: number) => [
    { x: cx - d / 2, y: cy, id: 0 },
    { x: cx + d / 2, y: cy, id: 1 },
  ];
  await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: fingers(from) });
  for (let i = 1; i <= 10; i++) {
    await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: fingers(from + ((to - from) * i) / 10) });
    await page.waitForTimeout(16);
  }
  await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  await cdp.detach();
}

/**
 * Pinches to twice the spread about a point `dx` px into the feature, and
 * checks the feature's top-left corner went where scaling by two about that
 * point puts it: the point stayed under the fingers, and the scale is the
 * fingers'. With `whole`, the feature is on screen whole after, and twice as
 * wide.
 */
async function zoomsAbout(page: Page, frame: Locator, feature: Test, dx: number, whole: boolean) {
  const before = await locate(frame, feature);
  const ax = before.x + dx;
  const ay = before.cy;
  await pinch(page, ax, ay, 60, 120);
  // Settled: the same picture twice in a row.
  await expect
    .poll(async () => {
      const a = await locate(frame, feature);
      await page.waitForTimeout(200);
      const b = await locate(frame, feature);
      return Math.abs(a.x - b.x) + Math.abs(a.y - b.y);
    })
    .toBeLessThan(1);
  const after = await locate(frame, feature);
  expect(after.x, "the anchor drifted across").toBeCloseTo(ax - 2 * (ax - before.x), -1);
  expect(after.y, "the anchor drifted up or down").toBeCloseTo(ay - 2 * (ay - before.y), -1);
  if (whole) {
    expect(after.width / before.width).toBeGreaterThan(1.85);
    expect(after.width / before.width).toBeLessThan(2.15);
  }
}

test("a pinch on an image zooms about the fingers", async ({ page }) => {
  await open(page, "landscape.png");
  const frame = page.locator(".demo-frame .exav-viewer-surface");
  const sun = await locate(frame, SUN);
  await zoomsAbout(page, frame, SUN, sun.width / 2, true);
});

test("a pinch on a PDF zooms about the fingers", async ({ page }) => {
  await open(page, "report.pdf");
  await zoomsAbout(page, page.locator(".demo-frame .exav-viewer-surface"), RULE, 30, false);
});

test("a pinch on a sheet zooms about the fingers, and a tap takes a cell", async ({ page }) => {
  await open(page, "quote.xlsx");
  const grid = page.locator(".demo-frame .exav-viewer-sheet-scroller");
  const said = page.locator(".demo-frame .exav-viewer-sheet-said");
  // The page has settled.
  await expect(said).toHaveText(/^A1/);
  await page.evaluate(() => document.fonts.ready);
  const box = (await grid.boundingBox())!;
  const width = () => page.locator(".demo-frame .exav-viewer-sheet-spacer").evaluate((e) => e.getBoundingClientRect().width);
  const before = await width();
  await pinch(page, box.x + 300, box.y + 200, 60, 120);
  await expect.poll(async () => (await width()) / before).toBeCloseTo(2, 1);
  expect(await grid.evaluate((e) => [e.scrollLeft, e.scrollTop].map(Math.round))).toEqual([300, 200]);
  // Neither finger's lift is a tap.
  await expect(said).not.toHaveText(/^[B-Z]/);
  await page.touchscreen.tap(box.x + 92 + 352 - 300 + 20, box.y + 100);
  await expect(said).toHaveText(/^B/);
});

test("a pinch on a drawing zooms about the fingers", async ({ page }) => {
  await open(page, "plan.dwg");
  // The column alone: the walls' antialiased edges are as grey as it is.
  await page.getByRole("button", { name: "None" }).click();
  await page.locator(".exav-viewer-layer", { hasText: "COLUMNS" }).getByRole("checkbox").check();
  await page.waitForTimeout(300);
  // About a point well left of the column, which sits near the middle of the
  // canvas, where zooming about the fingers and about the centre agree.
  await zoomsAbout(page, page.locator(".demo-frame .exav-viewer-cad-canvas"), COLUMN, -150, true);
});

// A frame drawn per event queues behind the last on a large drawing, and the
// zoom lags seconds behind the fingers: while the events go on the canvas is
// scaled where it is (a CSS transform), and a sharp frame follows the pause.
test("a ctrl and wheel zoom on a drawing scales the canvas, and draws sharp once it pauses", async ({ page }) => {
  await open(page, "plan.dwg");
  await stopClock(page);
  const canvas = page.locator(".demo-frame .exav-viewer-cad-canvas");
  await canvas.evaluate((el: HTMLCanvasElement) => {
    const gl = el.getContext("webgl2")!;
    // A frame clears colour and depth together; nothing else here does.
    const w = window as unknown as { frames: number };
    w.frames = 0;
    const clear = gl.clear.bind(gl);
    gl.clear = (mask: number) => {
      if (mask & gl.DEPTH_BUFFER_BIT) w.frames++;
      clear(mask);
    };
  });
  const look = () => canvas.evaluate((el: HTMLCanvasElement) => ({ frames: (window as unknown as { frames: number }).frames, transform: el.style.transform }));
  // A third of a second of events, a frame apart: short of the time after which a sharp frame is drawn anyway.
  for (let i = 0; i < 20; i++) {
    await canvas.evaluate((el) => {
      const at = el.parentElement!.getBoundingClientRect();
      el.dispatchEvent(new WheelEvent("wheel", { deltaY: -3, ctrlKey: true, clientX: at.left + at.width / 2, clientY: at.top + at.height / 2, bubbles: true, cancelable: true }));
    });
    await page.clock.runFor(17);
  }
  // Not a frame per event, but the canvas moved to where the camera is.
  const during = await look();
  expect(during.frames).toBe(0);
  expect(during.transform).toMatch(/^translate\(.*\) scale\(1\.[0-9]+\)$/);
  // Then one sharp frame, and the canvas as drawn.
  await page.clock.runFor(500);
  expect(await look()).toEqual({ frames: 1, transform: "" });
});

// Safari reports a trackpad pinch as gesture events, whose scale is the total
// since the start, and may send ctrl+wheel events for the same pinch.
test("Safari's gesture events zoom a drawing by their scale, once", async ({ page }) => {
  await open(page, "plan.dwg");
  await stopClock(page);
  const canvas = page.locator(".demo-frame .exav-viewer-cad-canvas");
  /** One gesture event about the middle, and with `wheel` the ctrl+wheel one of the same pinch. */
  const gesture = (type: string, scale: number, wheel = false) =>
    canvas.evaluate(
      (el, { type, scale, wheel }) => {
        const at = el.parentElement!.getBoundingClientRect();
        const pos = { clientX: at.left + at.width / 2, clientY: at.top + at.height / 2 };
        el.dispatchEvent(Object.assign(new Event(type, { bubbles: true, cancelable: true }), { scale, ...pos }));
        if (wheel) el.dispatchEvent(new WheelEvent("wheel", { ...pos, deltaY: -3, ctrlKey: true, bubbles: true, cancelable: true }));
      },
      { type, scale, wheel },
    );
  await gesture("gesturestart", 1);
  for (let i = 1; i <= 10; i++) {
    await gesture("gesturechange", 1 + i * 0.1, true);
    await page.clock.runFor(17);
  }
  const scale = Number(/scale\(([0-9.]+)\)/.exec(await canvas.evaluate((el: HTMLElement) => el.style.transform))?.[1]);
  await gesture("gestureend", 2);
  expect(scale).toBeGreaterThan(1.9);
  expect(scale).toBeLessThan(2.1);
});

test("ctrl and the wheel, a desktop trackpad's pinch, zoom a PDF about the cursor and not the page", async ({ page }) => {
  await open(page, "report.pdf");
  const frame = page.locator(".demo-frame .exav-viewer-surface");
  const before = await locate(frame, RULE);
  await page.mouse.move(before.cx, before.cy);
  await page.keyboard.down("Control");
  for (let i = 0; i < 5; i++) await page.mouse.wheel(0, -40);
  await page.keyboard.up("Control");
  await page.waitForTimeout(800);
  const after = await locate(frame, RULE);
  expect(Math.abs(after.cx - before.cx)).toBeLessThan(8);
  expect(Math.abs(after.cy - before.cy)).toBeLessThan(8);
  expect(after.width).toBeGreaterThan(before.width * 1.2);
  // The page around the viewer did not zoom.
  expect(await page.evaluate(() => window.visualViewport?.scale ?? 1)).toBe(1);
});
