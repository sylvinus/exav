import { expect, it } from "vitest";

import { leavesToPage } from "./keys.js";

const press = (key: string, shiftKey = false) => ({ key, shiftKey });

it("a canvas set to vertical leaves Left and Right, alone, to the page", () => {
  expect(leavesToPage("vertical", press("ArrowLeft"))).toBe(true);
  expect(leavesToPage("vertical", press("ArrowRight"))).toBe(true);
});

it("a canvas set to vertical keeps Up, Down, Shift and an arrow, +, - and 0", () => {
  for (const k of ["ArrowUp", "ArrowDown", "+", "=", "-", "_", "0"]) expect(leavesToPage("vertical", press(k)), k).toBe(false);
  expect(leavesToPage("vertical", press("ArrowLeft", true))).toBe(false);
  expect(leavesToPage("vertical", press("ArrowRight", true))).toBe(false);
});

it("a canvas set to all, or to nothing, keeps every arrow", () => {
  for (const mode of ["all", undefined] as const) {
    for (const k of ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"]) expect(leavesToPage(mode, press(k)), `${mode} ${k}`).toBe(false);
  }
});
