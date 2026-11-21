import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import type { CanvasWheel } from "../core/wheel.js";
import { fitDistance } from "./camera.js";
import { createScene, FOV, type SceneView } from "./scene.js";

// jsdom has no WebGL: the renderer is a canvas that draws nothing. The camera and
// the orbit controls are three's own, so the wheel and the keys act on them.
class NoGL {
  domElement = document.createElement("canvas");
  shadowMap = {};
  setPixelRatio() {}
  setClearAlpha() {}
  setSize() {}
  render() {}
  dispose() {}
  forceContextLoss() {}
}
const three = { ...THREE, WebGLRenderer: NoGL } as unknown as typeof THREE;

beforeAll(() => vi.stubGlobal("ResizeObserver", class { observe() {} disconnect() {} }));
afterAll(() => vi.unstubAllGlobals());

const views: SceneView[] = [];
const hearers: ((e: WheelEvent) => void)[] = [];
afterEach(() => {
  for (const v of views.splice(0)) v.destroy();
  for (const h of hearers.splice(0)) window.removeEventListener("wheel", h);
  document.body.replaceChildren();
});

function scene(options: { wheel?: CanvasWheel; keyboard?: boolean; fitRadius?: number; width?: number } = {}) {
  const root = document.createElement("div");
  document.body.append(root);
  // jsdom lays nothing out: the root's size is the test's.
  const { fitRadius, width = 0, ...rest } = options;
  const box = { width, height: 600 };
  Object.defineProperty(root, "clientWidth", { get: () => box.width });
  Object.defineProperty(root, "clientHeight", { get: () => box.height });
  const view = createScene({
    three,
    Controls: OrbitControls,
    root,
    file: { name: "a.stl", kind: "STL" },
    renderer: {},
    camera: { near: 0.1, far: 1000, position: new THREE.Vector3(0, 0, 10), target: new THREE.Vector3(0, 0, 0), ...(fitRadius !== undefined && { fitRadius }) },
    ...rest,
  });
  views.push(view);
  const canvas = view.gl.domElement;
  // Zooming to the cursor reads the canvas's box.
  canvas.getBoundingClientRect = () => ({ left: 0, top: 0, right: 800, bottom: 600, width: 800, height: 600, x: 0, y: 0, toJSON() {} });
  // What a listener of the page sees of every wheel: whether something took it.
  const page: boolean[] = [];
  const hear = (e: WheelEvent) => page.push(e.defaultPrevented);
  window.addEventListener("wheel", hear);
  hearers.push(hear);
  return { view, root, canvas, page, box, distance: () => view.camera.position.distanceTo(view.controls.target) };
}

const wheel = (target: Element, init: WheelEventInit) => {
  const e = new WheelEvent("wheel", { bubbles: true, cancelable: true, clientX: 400, clientY: 300, ...init });
  target.dispatchEvent(e);
  return e;
};

describe("wheel", () => {
  it("zooms by default, and the page does not scroll", () => {
    const { view, canvas, distance } = scene();
    const e = wheel(canvas, { deltaY: -100 });
    view.controls.update();
    expect(distance()).toBeLessThan(10);
    expect(e.defaultPrevented).toBe(true);
  });

  it("page: a plain wheel does nothing to the view and is left to the page, which hears it", () => {
    const { view, canvas, page, distance } = scene({ wheel: "page" });
    const e = wheel(canvas, { deltaY: -100 });
    view.controls.update();
    expect(distance()).toBeCloseTo(10, 9);
    expect(e.defaultPrevented).toBe(false);
    expect(page).toEqual([false]);
    // The controls' zoom is on again for what is not a plain wheel.
    expect(view.controls.enableZoom).toBe(true);
  });

  it("page: Ctrl or Meta with the wheel, a pinch, zooms", () => {
    const { view, canvas, distance } = scene({ wheel: "page" });
    // After a plain wheel, which switched the controls' zoom off while they saw it.
    wheel(canvas, { deltaY: -100 });
    const e = wheel(canvas, { deltaY: -100, ctrlKey: true });
    view.controls.update();
    expect(distance()).toBeLessThan(10);
    expect(e.defaultPrevented).toBe(true);
    const before = distance();
    wheel(canvas, { deltaY: -100, metaKey: true });
    view.controls.update();
    expect(distance()).toBeLessThan(before);
  });

  it("pan: a plain wheel moves the view as a page would scroll, and keeps the distance", () => {
    const { view, canvas, distance } = scene({ wheel: "pan" });
    const e = wheel(canvas, { deltaY: 60, deltaX: 30 });
    expect(e.defaultPrevented).toBe(true);
    expect(distance()).toBeCloseTo(10, 9);
    // Down and right: the camera goes down and right, the model the other way.
    expect(view.controls.target.y).toBeLessThan(0);
    expect(view.controls.target.x).toBeGreaterThan(0);
    expect(view.camera.position.y).toBeCloseTo(view.controls.target.y, 9);
    // 60 px of 600, in a view 2 * 10 * tan(22.5deg) = 8.28 tall.
    expect(view.controls.target.y).toBeCloseTo(-(60 / 600) * 8.2843, 3);
    const before = view.controls.target.y;
    wheel(canvas, { deltaY: -60 });
    expect(view.controls.target.y).toBeCloseTo(before + (60 / 600) * 8.2843, 3);
  });

  it("pan: a line of a wheel counts 16 pixels", () => {
    const { view, canvas } = scene({ wheel: "pan" });
    wheel(canvas, { deltaY: 1, deltaMode: 1 });
    expect(view.controls.target.y).toBeCloseTo(-(16 / 600) * 8.2843, 3);
  });

  it("pan: Ctrl with the wheel zooms", () => {
    const { view, canvas, distance } = scene({ wheel: "pan" });
    const e = wheel(canvas, { deltaY: -100, ctrlKey: true });
    view.controls.update();
    expect(distance()).toBeLessThan(10);
    expect(e.defaultPrevented).toBe(true);
    expect(view.controls.target.y).toBeCloseTo(0, 9);
  });

  it("stops listening when destroyed", () => {
    const { view, root, canvas, distance } = scene({ wheel: "pan" });
    view.destroy();
    // Destroying removes the canvas: put it back under the root to see what the root still does with it.
    root.append(canvas);
    wheel(canvas, { deltaY: 60 });
    expect(view.controls.target.y).toBeCloseTo(0, 9);
    expect(distance()).toBeCloseTo(10, 9);
  });
});

describe("keyboard", () => {
  const press = (canvas: Element, key: string) => {
    const e = new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true });
    canvas.dispatchEvent(e);
    return e;
  };

  it("is on by default: the canvas is a tab stop and takes the arrows, +, - and 0", () => {
    const { view, canvas } = scene();
    expect(canvas.getAttribute("tabindex")).toBe("0");
    const from = view.camera.position.toArray();
    expect(press(canvas, "ArrowRight").defaultPrevented).toBe(true);
    expect(view.camera.position.toArray()).not.toEqual(from);
    for (const key of ["+", "-", "0"]) expect(press(canvas, key).defaultPrevented, key).toBe(true);
  });

  it("false: the canvas takes no key, so the host's stay its own, and is no tab stop", () => {
    const { view, canvas } = scene({ keyboard: false });
    expect(canvas.hasAttribute("tabindex")).toBe(false);
    // Still a picture with a name.
    expect(canvas.getAttribute("role")).toBe("img");
    expect(canvas.getAttribute("aria-label")).toBe("a.stl (STL)");
    const from = view.camera.position.toArray();
    for (const key of ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "+", "=", "-", "_", "0"]) expect(press(canvas, key).defaultPrevented, key).toBe(false);
    expect(view.camera.position.toArray()).toEqual(from);
  });

  it("false: the wheel still works", () => {
    const { view, canvas, distance } = scene({ keyboard: false });
    wheel(canvas, { deltaY: -100 });
    view.controls.update();
    expect(distance()).toBeLessThan(10);
  });
});

describe("framing", () => {
  const radius = 2;
  const press = (canvas: Element, key: string, shiftKey = false) => canvas.dispatchEvent(new KeyboardEvent("keydown", { key, shiftKey, bubbles: true, cancelable: true }));

  it("puts the camera on its line to the target at the distance that holds the sphere in the view's shape", () => {
    // 300 by 600: the narrow side is the width.
    const { view, distance } = scene({ fitRadius: radius, width: 300 });
    expect(distance()).toBeCloseTo(fitDistance(radius, FOV, 0.5), 9);
    expect(distance()).toBeCloseTo(11.341, 3);
    expect(view.camera.position.toArray().map((v) => Math.round(v * 1e6) / 1e6).slice(0, 2)).toEqual([0, 0]);
    expect(view.camera.position.z).toBeGreaterThan(0);
    // And the same sphere in a wide view: the height is.
    expect(scene({ fitRadius: radius, width: 1200 }).distance()).toBeCloseTo(6.01, 2);
  });

  it("takes the camera's own place when no fit is asked for", () => {
    const { distance, box, view } = scene({ width: 300 });
    box.width = 1200;
    view.resize();
    expect(distance()).toBeCloseTo(10, 9);
  });

  it("is fitted again when the view changes shape, as long as the camera has not been moved", () => {
    const { view, box, distance } = scene({ fitRadius: radius, width: 300 });
    for (const width of [1200, 200, 600]) {
      box.width = width;
      view.resize();
      expect(distance(), String(width)).toBeCloseTo(fitDistance(radius, FOV, width / 600), 9);
    }
  });

  it("leaves the camera where the user put it", () => {
    const { view, canvas, box, distance } = scene({ fitRadius: radius, width: 300 });
    press(canvas, "+");
    const moved = distance();
    expect(moved).toBeLessThan(fitDistance(radius, FOV, 0.5));
    box.width = 1200;
    view.resize();
    expect(distance()).toBeCloseTo(moved, 9);
    // Moving the view sideways is moving the camera too.
    const fresh = scene({ fitRadius: radius, width: 300 });
    press(fresh.canvas, "ArrowRight");
    const [x] = fresh.view.camera.position.toArray();
    fresh.box.width = 1200;
    fresh.view.resize();
    expect(fresh.view.camera.position.x).toBeCloseTo(x!, 9);
  });

  it("0 fits again to the shape the view has now", () => {
    const { view, canvas, box, distance } = scene({ fitRadius: radius, width: 300 });
    press(canvas, "+");
    press(canvas, "ArrowRight", true);
    expect(view.controls.target.x).not.toBe(0);
    box.width = 1200;
    view.resize();
    press(canvas, "0");
    expect(distance()).toBeCloseTo(fitDistance(radius, FOV, 2), 9);
    expect(view.controls.target.toArray()).toEqual([0, 0, 0]);
    // And the camera follows the view again.
    box.width = 400;
    view.resize();
    expect(distance()).toBeCloseTo(fitDistance(radius, FOV, 400 / 600), 9);
  });

  it("keeps the model inside the far plane in a very narrow view", () => {
    const { view } = scene({ fitRadius: radius, width: 1 });
    expect(view.camera.far).toBeGreaterThan(view.camera.position.length() + radius);
  });
});
