import { describe, expect, it } from "vitest";

import type { TextData } from "./exav/protocol.js";
import { indexRuns, quoteAreas } from "./exav/text.js";
import { searchOrder } from "./renderer.js";

const EOL = 4;

/** Runs of 10pt text, 5pt a character, each `[text, x, y]` of its baseline's start (y down) running along `(a, b)`. */
function data(runs: [string, number, number][], [a, b] = [1, 0]): TextData {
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
    runs: new Float64Array(runs.flatMap(([t, x, y]) => [a!, b!, -b!, a!, x, y, 10, [...t].length * 5, EOL, -1])),
    edges: new Float32Array(edges),
    order: new Uint32Array(runs.map((_, i) => i)),
    gaps: "",
  };
}

describe("quoteAreas", () => {
  const page = { width: 600, height: 800 };

  it("follows a quote over a line cut by a hyphen, a box per line, and leaves out the spaces between", () => {
    const index = indexRuns(data([["Les pénalités de re-", 100, 100], [" ", 200, 100], ["tard sont fixées.", 100, 112]]));
    const areas = quoteAreas(index, page, "Pénalités de retard")!;
    expect(areas).toHaveLength(2);
    expect(areas[0]!.x * 600).toBeCloseTo(120);
    expect(areas[0]!.y * 800).toBeCloseTo(92);
    expect(areas[1]!.x * 600).toBeCloseTo(100);
    expect(areas[1]!.width * 600).toBeCloseTo(20);
    expect(areas[1]!.y * 800).toBeCloseTo(104);
  });

  it("places a run that goes down the page as it is shown", () => {
    const [a] = quoteAreas(indexRuns(data([["abcd", 300, 100]], [0, 1])), { width: 800, height: 600 }, "abcd")!;
    // Along the page's height, from 100pt down; across, the glyphs' tops to the right: the descent 2pt left of x = 300, the ascent 8pt right.
    expect(a!.y * 600).toBeCloseTo(100);
    expect(a!.height * 600).toBeCloseTo(20);
    expect(a!.x * 800).toBeCloseTo(298);
    expect(a!.width * 800).toBeCloseTo(10);
  });
});

describe("searchOrder", () => {
  it("looks on the page named, then the nearest pages, then from the first without one", () => {
    expect(searchOrder(3, 6)).toEqual([3, 4, 2, 5, 1, 6]);
    expect(searchOrder(undefined, 3)).toEqual([1, 2, 3]);
    expect(searchOrder(9, 2)).toEqual([1, 2]);
  });
});
