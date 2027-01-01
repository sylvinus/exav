import { describe, expect, it } from "vitest";

import type { TextData } from "./protocol.js";
import { buildTextLayer, indexRuns, MAX_RUN_SPANS, quoteAreas } from "./text.js";

const PAGE = { width: 200, height: 100 };

/** Runs of 10 pt text, a character 5 pt wide, each `[text, x, y, flags]`. */
function data(runs: [string, number, number, number][]): TextData {
  const edges: number[] = [];
  const starts = [0];
  let text = "";
  for (const [t] of runs) {
    text += t;
    starts.push(text.length);
    [...t].forEach((_, i) => edges.push(i * 5, i * 5 + 5));
  }
  return {
    text,
    starts: new Uint32Array(starts),
    runs: new Float64Array(runs.flatMap(([t, x, y, flags]) => [1, 0, 0, 1, x, y, 10, [...t].length * 5, flags, -1])),
    edges: new Float32Array(edges),
    order: new Uint32Array(runs.map((_, i) => i)),
    gaps: "",
  };
}

const EOL = 4;
const SPACE = 8;
const HIDDEN = 16;

describe("the text layer", () => {
  it("is arranged as the structure tree has it, in its order, with what it does not name after", () => {
    const page = data([["page 3", 0, 90, EOL], ["second", 20, 50, EOL], ["First", 20, 30, EOL], ["cell", 20, 70, EOL]]);
    // Each run's marked content: the footer is in none.
    [-1, 1, 0, 2].forEach((mcid, i) => (page.runs[i * 10 + 9] = mcid));
    const layer = document.createElement("div");
    buildTextLayer(
      layer,
      {
        ...page,
        structure: {
          elements: [
            { role: "Sect", lang: "not a tag!" },
            { role: "H", parent: 0, lang: "fr" },
            { role: "P", parent: 0 },
            { role: "Table", parent: 0 },
            { role: "TR", parent: 3 },
            { role: "TH", parent: 4, scope: "row", colSpan: 2 },
            { role: "Figure", parent: 0, alt: 'A <b>plan"' },
          ],
          content: [[0, 1], [1, 2], [2, 5], [3, 6]],
          lang: "en-GB",
        },
      },
      PAGE,
    );
    expect(layer.lang).toBe("en-GB");
    const outline = (e: Element): string => {
      if (e.tagName === "BR") return "";
      if (e.tagName === "SPAN") return e.textContent!;
      const attributes = [...e.attributes].map((a) => `${a.name}=${a.value}`).join(" ");
      return `(${attributes}${[...e.children].map(outline).filter(Boolean).map((c) => ` ${c}`).join("")})`;
    };
    expect([...layer.children].map(outline).filter(Boolean)).toEqual([
      "( (role=heading aria-level=2 lang=fr First) (role=paragraph second) (role=table (role=row (role=rowheader aria-colspan=2 cell))) (role=img aria-label=A <b>plan\"))",
      "page 3",
    ]);
  });

  it("is a span a run, with the spaces and line ends a copy keeps", () => {
    const layer = document.createElement("div");
    buildTextLayer(layer, data([["<img src=x>", 20, 30, 0], ["two", 90, 30, SPACE | EOL], ["gone", 0, 60, HIDDEN | EOL], ["three", 20, 50, EOL]]), PAGE);
    expect([...layer.children].map((e) => (e.tagName === "BR" ? "\n" : e.textContent))).toEqual(["<img src=x> ", "two", "\n", "three", "\n"]);
    expect(layer.querySelector("img")).toBeNull();
    const first = layer.querySelector("span")!;
    expect([first.style.left, first.style.top, first.style.getPropertyValue("--font-height")]).toEqual(["10%", "22%", "10px"]);
  });

  it("is a span a line past the number of runs worth an element each", () => {
    const runs: [string, number, number, number][] = Array.from({ length: MAX_RUN_SPANS + 1 }, (_, i) => ["a", i % 2 ? 40 : 20, 30, i % 2 ? SPACE | EOL : 0]);
    const layer = document.createElement("div");
    buildTextLayer(layer, data(runs), PAGE);
    expect(layer.querySelectorAll("span")).toHaveLength(Math.ceil(runs.length / 2));
    expect(layer.querySelector("span")!.textContent).toBe("a a");
  });
});

describe("a quote", () => {
  it("is boxed a run at a time, from the edges of its characters", () => {
    const index = indexRuns(data([["The roof", 20, 30, EOL], ["was fine.", 20, 50, EOL]]));
    expect(quoteAreas(index, PAGE, "ROOF was")).toEqual([
      { x: 0.2, y: 0.22, width: 0.1, height: 0.1 },
      { x: 0.1, y: 0.42, width: 0.075, height: 0.1 },
    ].map((a) => ({ x: expect.closeTo(a.x), y: expect.closeTo(a.y), width: expect.closeTo(a.width), height: expect.closeTo(a.height) })));
    expect(quoteAreas(index, PAGE, "chimney")).toBeNull();
  });
});
