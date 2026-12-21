import { describe, expect, it } from "vitest";

import type { ModelMeta, ModelStats } from "./engine.js";
import { modelInfo } from "./info.js";

const stats: ModelStats = { triangles: 12, noArea: 0, vertices: 8, area: 24, volume: 8, shells: 1, openEdges: 0, nonManifoldEdges: 0, flippedEdges: 0, partial: false };
const meta = (bounds: ModelMeta["bounds"] = [0, 1, 2, 2, 4, 6]): ModelMeta =>
  ({ origin: [0, 0, 0], bounds, framing: null, batches: [], elements: [], nodes: [], warnings: { unsupported: {}, invalid: 0, booleansSkipped: 0, truncated: 0, damaged: false } }) as ModelMeta;

describe("the model's info", () => {
  it("has the size along the file's axes at once, and says the figures are being made", () => {
    expect(modelInfo(meta(), 12, "waiting")).toEqual({ triangles: 12, sizeX: 2, sizeY: 3, sizeZ: 4, figures: 0 });
  });

  it("has the reader's figures when they are in", () => {
    expect(modelInfo(meta(), 12, stats)).toEqual({
      triangles: 12,
      sizeX: 2,
      sizeY: 3,
      sizeZ: 4,
      figures: 1,
      noArea: 0,
      vertices: 8,
      shells: 1,
      area: 24,
      volume: 8,
      openEdges: 0,
      nonManifoldEdges: 0,
      flippedEdges: 0,
      partial: 0,
    });
  });

  it("counts the triangles drawn, and keeps apart the ones of the file that have no area", () => {
    // The reader's count is the file's: 14, 2 of them not drawn.
    const info = modelInfo(meta(), 12, { ...stats, triangles: 14, noArea: 2 });
    expect(info.triangles).toBe(12);
    expect(info.noArea).toBe(2);
  });

  it("has no volume for a surface that is not closed, and says when it is part of the file", () => {
    const info = modelInfo(meta(), 12, { ...stats, volume: null, openEdges: 3, partial: true });
    expect("volume" in info).toBe(false);
    expect(info.openEdges).toBe(3);
    expect(info.partial).toBe(1);
  });

  it("says the figures are not available, and keeps what it knew", () => {
    expect(modelInfo(meta(), 12, "failed")).toEqual({ triangles: 12, sizeX: 2, sizeY: 3, sizeZ: 4, figures: -1 });
  });

  it("gives the unit a file states, as its size in metres, and none for a file that does not", () => {
    const inches = { ...meta(), unit: { name: "inch", metres: 0.0254 } };
    expect(modelInfo(inches, 12, "waiting")).toEqual({ triangles: 12, unit: 0.0254, sizeX: 2, sizeY: 3, sizeZ: 4, figures: 0 });
    expect("unit" in modelInfo({ ...meta(), unit: null }, 12)).toBe(false);
    expect("unit" in modelInfo(meta(), 12)).toBe(false);
  });

  it("counts the points of a point cloud, which has a size and no figures", () => {
    expect(modelInfo(meta(), 0, undefined, 500)).toEqual({ triangles: 0, points: 500, sizeX: 2, sizeY: 3, sizeZ: 4 });
    // None where there are none.
    expect("points" in modelInfo(meta(), 12)).toBe(false);
  });

  it("is the triangles and size alone for a model with no figures, or the triangles for one with nothing drawn", () => {
    expect(modelInfo(meta(), 5)).toEqual({ triangles: 5, sizeX: 2, sizeY: 3, sizeZ: 4 });
    expect(modelInfo(meta(null), 0)).toEqual({ triangles: 0 });
  });
});
