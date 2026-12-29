import { describe, expect, it } from "vitest";

import type { PdfLayers } from "./engine.js";
import { createLayers } from "./layers.js";

/** As the module writes one: a flag that is false is left out. */
const layer = (id: string, view = true, locked = false) => ({ id, name: id.toUpperCase(), ...(view && { view, print: view }), ...(locked && { locked }) });

/** Walls (locked), then under a heading two of which one shows at once, and one layer named twice. */
const DOCUMENT: PdfLayers = {
  layers: [layer("a", true, true), layer("b"), layer("c", false), layer("unlisted", false)],
  order: [{ level: 0, layer: 0 }, { level: 0, label: "Variants" }, { level: 1, layer: 1 }, { level: 1, layer: 2 }, { level: 1, layer: 1 }],
  radioGroups: [[1, 2]],
};

function setup(data: PdfLayers = DOCUMENT) {
  const applied: string[][] = [];
  const list = createLayers((off) => void applied.push(off));
  list.load(data);
  const shown = () => list.controller.get().items.map((i) => `${i.id}${i.heading ? "" : i.visible ? "+" : "-"}`);
  return { list, applied, shown, items: () => list.controller.get().items };
}

describe("a PDF's layers", () => {
  it("are listed as the file lists them, with headings, nesting and locks, each once", () => {
    const t = setup();
    expect(t.items()).toEqual([
      { id: "a", name: "A", color: "", visible: true, level: 0, locked: true },
      { id: "h1", name: "Variants", color: "", visible: true, level: 0, heading: true },
      { id: "b", name: "B", color: "", visible: true, level: 1 },
      { id: "c", name: "C", color: "", visible: false, level: 1 },
    ]);
  });

  it("are all listed where the file has no list", () => {
    expect(setup({ ...DOCUMENT, order: [] }).shown()).toEqual(["a+", "b+", "c-", "unlisted-"]);
  });

  it("keep one of an exclusive set on, and a locked one as it is", () => {
    const t = setup();
    t.list.controller.setVisible("c", true);
    expect(t.shown()).toEqual(["a+", "h1", "b-", "c+"]);
    expect(t.applied).toEqual([["b", "unlisted"]]);
    t.list.controller.setVisible("a", false);
    expect([t.shown()[0], t.applied.length]).toEqual(["a+", 1]);
  });

  it("go all off or all on but for locks and exclusive sets", () => {
    const t = setup();
    t.list.controller.setAll(false);
    expect(t.shown()).toEqual(["a+", "h1", "b-", "c-"]);
    t.list.controller.setAll(true);
    expect(t.shown()).toEqual(["a+", "h1", "b+", "c-"]);
  });
});
