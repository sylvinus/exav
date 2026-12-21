import { describe, expect, it } from "vitest";

import { batchLook, categoryColor, defaultColour } from "./colours.js";

const rgb = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)) as [number, number, number];
const spread = (hex: string) => {
  const c = rgb(hex);
  return Math.max(...c) - Math.min(...c);
};

describe("an IFC class's colour when the file gives none", () => {
  it("is neutral for walls and slabs, in any case", () => {
    for (const name of ["IFCWALL", "IFCWALLSTANDARDCASE", "IFCSLAB", "IfcWall"]) {
      const c = defaultColour(name);
      expect(c.alpha).toBe(1);
      expect(spread(c.hex)).toBeLessThan(20);
    }
  });

  it("is blue and see-through for glass", () => {
    for (const name of ["IFCWINDOW", "IFCCURTAINWALL"]) {
      const c = defaultColour(name);
      const [r, , b] = rgb(c.hex);
      expect(b).toBeGreaterThan(r + 40);
      expect(c.alpha).toBeLessThan(0.6);
      expect(c.alpha).toBeGreaterThan(0);
    }
  });

  it("is brown for doors and tile red for roofs", () => {
    const [r, g, b] = rgb(defaultColour("IFCDOOR").hex);
    expect(r).toBeGreaterThan(g);
    expect(g).toBeGreaterThan(b);
    const [rr, rg, rb] = rgb(defaultColour("IFCROOF").hex);
    expect(rr).toBeGreaterThan(rg + 60);
    expect(rr).toBeGreaterThan(rb + 60);
  });

  it("is an opaque neutral grey for a class the table does not list, whatever it is called", () => {
    for (const name of ["IFCSOMETHINGNEW", "", "constructor", "__proto__", "toString"]) {
      const c = defaultColour(name);
      expect(c.alpha).toBe(1);
      expect(c.hex).toMatch(/^#[0-9a-f]{6}$/);
      expect(spread(c.hex)).toBeLessThan(10);
    }
  });

  it("is the layer list's swatch too", () => {
    expect(categoryColor("IFCDOOR")).toBe(defaultColour("IFCDOOR").hex);
  });

  it("is used for a batch only where the file gives no colour", () => {
    expect(batchLook([0.1, 0.2, 0.3, 0.5], "IFCWINDOW")).toEqual({ rgb: [0.1, 0.2, 0.3], alpha: 0.5 });
    const door = batchLook(null, "IFCDOOR");
    expect(door.alpha).toBe(1);
    expect(door.rgb.map((v) => Math.round(v * 255))).toEqual(rgb(defaultColour("IFCDOOR").hex));
    expect(batchLook(null, "IFCWINDOW").alpha).toBeLessThan(1);
  });
});
