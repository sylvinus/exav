// The 3MF module as its worker calls it: a module of its own, which no other
// model loads, and what the plugin makes of its answer.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { beforeAll, describe, expect, it } from "vitest";

import init, { parseThreemf } from "../../wasm/exav_viewer_threemf.js";
import { storedZip } from "../test/stored-zip.js";
import { modelRequest, modelWarnings, type ModelMeta } from "./engine.js";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

beforeAll(async () => {
  await init({ module_or_path: fs.readFileSync(path.join(root, "wasm", "exav_viewer_threemf_bg.wasm")) });
});

describe("a 3MF", () => {
  // A tetrahedron of volume 1/6 in inches, in a package by its relationships.
  const model =
    '<model unit="inch" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02"><resources><object id="1"><mesh>' +
    '<vertices><vertex x="0" y="0" z="0"/><vertex x="1" y="0" z="0"/><vertex x="0" y="1" z="0"/><vertex x="0" y="0" z="1"/></vertices>' +
    '<triangles><triangle v1="0" v2="2" v3="1"/><triangle v1="0" v2="1" v3="3"/><triangle v1="0" v2="3" v3="2"/><triangle v1="1" v2="2" v3="3"/></triangles>' +
    '</mesh></object></resources><build><item objectid="1"/></build></model>';
  const rels =
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Target="/3D/part.model" Id="r" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/></Relationships>';
  const text = (s: string) => new TextEncoder().encode(s);
  const file = storedZip([
    ["_rels/.rels", text(rels)],
    ["3D/part.model", text(model)],
  ]);

  /** A package read within these limits of its parts: no limit on the images, and none on the model. */
  const read = (bytes: Uint8Array, maxTriangles: number, maxPartBytes: number, maxImageBytes = 0) => parseThreemf(bytes, maxTriangles, maxPartBytes, maxImageBytes, 0, 0, 0);

  it("is read from its package, and its unit and what is left out reach the meta", () => {
    const m = read(file, 100, 0);
    const meta = JSON.parse(m.metaJson()) as ModelMeta;
    expect(m.takeIndices().length / 3).toBe(4);
    expect(meta.unit).toEqual({ name: "inch", metres: 0.0254 });
    expect(meta.bounds).toEqual([0, 0, 0, 1, 1, 1]);
    expect(modelWarnings(meta, "3mf")).toEqual([]);
    // The figures are in the file's unit, and the volume is closed.
    expect(JSON.parse(m.statsJson())).toMatchObject({ triangles: 4, noArea: 0, shells: 1, volume: expect.closeTo(1 / 6, 9) });
    m.free();
    const part = read(file, 2, 0);
    expect(modelWarnings(JSON.parse(part.metaJson()) as ModelMeta, "3mf")).toEqual([{ key: "model_partial", count: 1 }]);
    part.free();
    expect(() => read(text("not a package"), 100, 0)).toThrow("not a ZIP package");
  });

  it("says the objects of type other that a component names, apart from the geometry it cannot draw", () => {
    // The tetrahedron as object 1, again as object 2 of type other, and both as the components of object 3.
    const mesh = /<mesh>[\s\S]*<\/mesh>/.exec(model)![0];
    const withOther = model
      .replace("</resources>", `<object id="2" type="other">${mesh}</object><object id="3"><components><component objectid="1"/><component objectid="2"/></components></object></resources>`)
      .replace('<item objectid="1"/>', '<item objectid="3"/>');
    const m = read(
      storedZip([
        ["_rels/.rels", text(rels)],
        ["3D/part.model", text(withOther)],
      ]),
      100,
      0,
    );
    const meta = JSON.parse(m.metaJson()) as ModelMeta;
    expect(m.takeIndices().length / 3).toBe(4);
    expect(meta.warnings.unsupported).toEqual({ "other-object": 1 });
    expect(modelWarnings(meta, "3mf")).toEqual([{ key: "model_other_objects", count: 1 }]);
    m.free();
  });

  it("counts a triangle of no area in its figures, though it is not drawn", () => {
    // The tetrahedron's first face cut at the middle of its edge 0-1 (the point 4) leaves a crack, and a triangle of
    // no area on that edge closes it: the surface is closed, and the volume is given.
    const cracked = model
      .replace("</vertices>", '<vertex x="0.5" y="0" z="0"/></vertices>')
      .replace('<triangle v1="0" v2="2" v3="1"/>', '<triangle v1="0" v2="2" v3="4"/><triangle v1="4" v2="2" v3="1"/>');
    const readXml = (xml: string) =>
      read(
        storedZip([
          ["_rels/.rels", text(rels)],
          ["3D/part.model", text(xml)],
        ]),
        100,
        0,
      );
    const without = readXml(cracked);
    expect(JSON.parse(without.statsJson())).toMatchObject({ triangles: 5, noArea: 0, openEdges: 3, volume: null });
    without.free();
    const m = readXml(cracked.replace("</triangles>", '<triangle v1="4" v2="1" v3="0"/></triangles>'));
    expect(m.takeIndices().length / 3).toBe(5);
    expect(JSON.parse(m.statsJson())).toMatchObject({ triangles: 6, noArea: 1, openEdges: 0, volume: expect.closeTo(1 / 6, 9) });
    m.free();
  });

  it("has its model part held to the most bytes a package's part may inflate to, 0 being no limit", () => {
    expect(() => read(file, 100, model.length - 1)).toThrow("too large");
    read(file, 100, model.length).free();
    // Not a count of bytes: nothing is allowed.
    expect(() => read(file, 100, -1)).toThrow("too large");
    expect(() => read(file, 100, Number.NaN)).toThrow("too large");
  });

  describe("with a texture", () => {
    // A triangle on the three coordinates of a texture group, whose texture is a PNG of 4 by 2 in the package.
    const textured =
      '<model xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02" xmlns:m="http://schemas.microsoft.com/3dmanufacturing/material/2015/02"><resources>' +
      '<m:texture2d id="1" path="/3D/Textures/t.png" contenttype="image/png"/>' +
      '<m:texture2dgroup id="2" texid="1"><m:tex2coord u="0" v="0"/><m:tex2coord u="1" v="0"/><m:tex2coord u="1" v="1"/></m:texture2dgroup>' +
      '<object id="1"><mesh><vertices><vertex x="0" y="0" z="0"/><vertex x="1" y="0" z="0"/><vertex x="1" y="1" z="0"/></vertices>' +
      '<triangles><triangle v1="0" v2="1" v3="2" pid="2" p1="0" p2="1" p3="2"/></triangles></mesh></object></resources><build><item objectid="1"/></build></model>';
    const png = new Uint8Array(33);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 4, 0, 0, 0, 2]);
    const package_ = (image: Uint8Array | null) =>
      storedZip([["_rels/.rels", text(rels)], ["3D/part.model", text(textured)], ...(image ? ([["3D/Textures/t.png", image]] as [string, Uint8Array][]) : [])]);

    it("hands over the texture's image and the coordinates turned to start at the top", () => {
      const m = read(package_(png), 10, 0);
      const meta = JSON.parse(m.metaJson()) as ModelMeta;
      expect(meta.batches[0]).toMatchObject({ material: 0, uv: [0, -1] });
      expect(meta.materials![0]).toMatchObject({ doubleSided: true, base: { image: 0, coord: 0, wrapS: "repeat" } });
      expect(meta.images).toEqual([{ mime: "image/png", width: 4, height: 2, decode: [4, 2] }]);
      expect(Array.from(m.takeUvs(0))).toEqual([0, 1, 1, 1, 1, 0]);
      expect(Buffer.from(m.takeImage(0)).equals(png)).toBe(true);
      expect(modelWarnings(meta, "3mf")).toEqual([]);
      m.free();
    });

    it("is held to the bytes its texture parts may hold, and says a texture that is not there", () => {
      expect(JSON.parse(read(package_(png), 10, 0, png.length).metaJson()).images).toHaveLength(1);
      const cut = JSON.parse(read(package_(png), 10, 0, png.length - 1).metaJson()) as ModelMeta;
      expect(cut.images).toEqual([]);
      expect(modelWarnings(cut, "3mf")).toEqual([{ key: "model_textures_unreadable", count: 1 }]);
      const missing = JSON.parse(read(package_(null), 10, 0).metaJson()) as ModelMeta;
      expect(modelWarnings(missing, "3mf")).toEqual([{ key: "model_textures_unreadable", count: 1 }]);
      // The triangle is still drawn, plain.
      expect(missing.batches[0]).toMatchObject({ material: null, uv: [-1, -1] });
    });
  });

  it("is asked of the engine with those limits, and no other kind is", () => {
    const bytes = new ArrayBuffer(8);
    const o = { bytes, maxTriangles: 5, maxExtractedBytes: 77, maxBufferBytes: 88, maxPoints: 11, maxTextureBytes: 12, maxTextureSize: 13, maxTextures: 14 };
    const textures = { maxTextureBytes: 12, maxTextureSize: 13, maxTextures: 14 };
    expect(modelRequest({ ...o, kind: "3mf" })).toEqual({ kind: "3mf", bytes, maxTriangles: 5, maxPartBytes: 77, maxImageBytes: 88, textures });
    expect(modelRequest({ ...o, kind: "stl" })).toEqual({ kind: "stl", bytes, maxTriangles: 5 });
    expect(modelRequest({ ...o, kind: "ply" })).toEqual({ kind: "ply", bytes, maxTriangles: 5, maxPoints: 11 });
    expect(modelRequest({ ...o, kind: "gltf", files: [{ name: "a.bin", bytes }] })).toEqual({ kind: "gltf", bytes, maxTriangles: 5, files: [{ name: "a.bin", bytes }], textures });
    expect(modelRequest({ ...o, kind: "obj", files: [{ name: "a.mtl", bytes }] })).toEqual({ kind: "obj", bytes, maxTriangles: 5, files: [{ name: "a.mtl", bytes }], textures });
  });
});
