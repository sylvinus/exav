import { describe, expect, it } from "vitest";

import { columnName, createAxis, parseLocation } from "./geometry.js";

describe("the grid of a sheet", () => {
  // Rows 1 (hidden) and 3 (30) differ from the default of 10.
  const axis = createAxis(5, 10, [[1, 0], [3, 30]]);

  it("adds up the sizes", () => {
    expect([0, 1, 2, 3, 4, 5].map((i) => axis.offset(i))).toEqual([0, 10, 10, 20, 50, 60]);
    expect(axis.size(3)).toBe(30);
  });

  it("finds what holds a position, never a hidden one", () => {
    expect([-5, 9, 10, 49, 50, 999].map((p) => axis.at(p))).toEqual([0, 0, 2, 3, 4, 4]);
  });

  it("names columns and reads places", () => {
    expect([0, 25, 26, 701, 702].map(columnName)).toEqual(["A", "Z", "AA", "ZZ", "AAA"]);
    expect(parseLocation("'It''s'!$AB$3")).toEqual({ sheet: "It's", row: 2, col: 27 });
    expect(parseLocation("nowhere")).toBeNull();
  });
});
