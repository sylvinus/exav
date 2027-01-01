import { expect, it } from "vitest";

import { isFindKey, leavesToPage } from "./keys.js";

const press = (key: string, shiftKey = false) => ({ key, shiftKey });

it("the find's key is Ctrl+F, or Cmd+F on a Mac, with nothing else held, on any layout", () => {
  const key = (over: object = {}) => ({ key: "f", code: "KeyF", ctrlKey: true, metaKey: false, altKey: false, shiftKey: false, ...over });
  expect(isFindKey(key(), false)).toBe(true);
  expect(isFindKey(key({ key: "\u0430" }), false)).toBe(true);
  expect(isFindKey(key({ ctrlKey: false, metaKey: true }), true)).toBe(true);
  for (const [over, meta] of [[{}, true], [{ altKey: true }, false], [{ shiftKey: true }, false], [{ metaKey: true }, false], [{ ctrlKey: false }, false], [{ key: "g", code: "KeyG" }, false], [{ key: "u" }, false]] as const) {
    expect(isFindKey(key(over), meta), JSON.stringify(over)).toBe(false);
  }
});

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
