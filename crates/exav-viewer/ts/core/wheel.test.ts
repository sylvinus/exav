import { expect, it } from "vitest";

import { WHEELS, wheelDoes, wheelPixels } from "./wheel.js";

const plain = { ctrlKey: false, metaKey: false };

it("a plain wheel does what the option says, and zoom when there is none", () => {
  expect(wheelDoes(undefined, plain)).toBe("zoom");
  for (const wheel of WHEELS) expect(wheelDoes(wheel, plain)).toBe(wheel);
});

it("Ctrl or Meta with the wheel, a trackpad pinch, zooms whatever the option is", () => {
  for (const wheel of [...WHEELS, undefined]) {
    expect(wheelDoes(wheel, { ctrlKey: true, metaKey: false }), `ctrl ${wheel}`).toBe("zoom");
    expect(wheelDoes(wheel, { ctrlKey: false, metaKey: true }), `meta ${wheel}`).toBe("zoom");
  }
});

it("the image plugin's two values are in the set, with one more to leave the wheel to the page", () => {
  expect([...WHEELS]).toEqual(["zoom", "pan", "page"]);
});

it("a wheel's movement is in pixels: a line counts 16 and a page the height given", () => {
  expect(wheelPixels({ deltaX: 3, deltaY: 40, deltaMode: 0 }, 500)).toEqual({ dx: 3, dy: 40 });
  expect(wheelPixels({ deltaX: 1, deltaY: 3, deltaMode: 1 }, 500)).toEqual({ dx: 16, dy: 48 });
  expect(wheelPixels({ deltaX: 0, deltaY: 1, deltaMode: 2 }, 500)).toEqual({ dx: 0, dy: 500 });
});
