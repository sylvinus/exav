import { describe, expect, it } from "vitest";

import { choose, type Listed } from "./fonts.js";

const listed: Listed[] = [
  { file: "a.woff2", family: "A", weight: 700, standsFor: ["Wide"] },
  { file: "t.woff2", family: "T", ranges: [[0xe00, 0xe7f]] },
  { file: "j.woff2", family: "J", scripts: ["ja"] },
  { file: "c.woff2", family: "C", scripts: ["zh-Hans"] },
];

describe("the fonts of an Office file", () => {
  it("are those of the families it names, under its names", () => {
    expect(choose({ families: ["wide"], chars: [] }, listed)).toEqual([{ file: "a.woff2", family: "wide", bold: true, italic: false }]);
  });

  it("are those of the scripts it writes", () => {
    expect(choose({ families: [], chars: [[0xe01, 0xe01]] }, listed).map((f) => f.file)).toEqual(["t.woff2"]);
    expect(choose({ families: [], chars: [[0x4e00, 0x4e00]] }, listed).map((f) => f.file)).toEqual(["c.woff2"]);
    // With kana the Han characters are Japanese.
    expect(choose({ families: [], chars: [[0x3042, 0x3042], [0x4e00, 0x4e00]] }, listed).map((f) => f.file)).toEqual(["j.woff2"]);
    expect(choose({ families: [], chars: [[0x41, 0x7a]] }, listed)).toEqual([]);
  });
});
