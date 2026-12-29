// The model module as the worker calls it, and what the plugins make of its
// answer: the budget reaches the reader, the warnings name what is missing.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { beforeAll, describe, expect, it } from "vitest";

import init, { gltfFiles, mtlFiles, objFiles, openIfc, parseGltf, parseGltfWith, parseIfc, parseObj, parsePly, parseStl } from "../../wasm/exav_viewer_model.js";
import { modelWarnings, type ModelMeta } from "./engine.js";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
// The house of the browser tests, as exav-render's tests keep it.
const sample = (name: string) => new Uint8Array(fs.readFileSync(path.join(root, "..", "exav-render", "tests", "fixtures", "viewer", name)));

beforeAll(async () => {
  await init({ module_or_path: fs.readFileSync(path.join(root, "wasm", "exav_viewer_model_bg.wasm")) });
});

describe("the model module", () => {
  it("reads the demo house whole, and within a budget leaves elements out and says how many", () => {
    const whole = parseIfc(sample("house.ifc"), 6e6);
    const meta = JSON.parse(whole.metaJson()) as ModelMeta;
    // Four walls and a slab, twelve triangles each.
    expect(meta.elements.map((e) => e.class).sort()).toEqual(["IFCSLAB", "IFCWALL", "IFCWALL", "IFCWALL", "IFCWALL"]);
    expect(whole.takeIndices().length / 3).toBe(60);
    expect(modelWarnings(meta, "ifc")).toEqual([]);
    whole.free();

    const part = parseIfc(sample("house.ifc"), 30);
    const cut = JSON.parse(part.metaJson()) as ModelMeta;
    expect(cut.elements).toHaveLength(2);
    expect(modelWarnings(cut, "ifc")).toEqual([{ key: "model_truncated", count: 3 }]);
    const rough = { warnings: { ...cut.warnings, truncated: 0, inexactFaces: 2 } } as unknown as ModelMeta;
    expect(modelWarnings(rough, "step")).toEqual([{ key: "model_inexact_faces", count: 2 }]);
    part.free();
  });

  it("keeps the objects of type other apart from the geometry that is not drawn, in the warnings", () => {
    const warnings = (unsupported: Record<string, number>) => ({ unsupported, invalid: 0, booleansSkipped: 0, truncated: 0, damaged: false });
    const meta = (unsupported: Record<string, number>) => ({ warnings: warnings(unsupported) }) as ModelMeta;
    expect(modelWarnings(meta({ texture2d: 2, other: 1, "other-object": 3 }), "3mf")).toEqual([
      { key: "model_unsupported", count: 3 },
      { key: "model_other_objects", count: 3 },
    ]);
    expect(modelWarnings(meta({ "other-object": 1 }), "3mf")).toEqual([{ key: "model_other_objects", count: 1 }]);
    expect(modelWarnings(meta({ support: 2 }), "3mf")).toEqual([{ key: "model_unsupported", count: 2 }]);
  });

  it("says what the limits of the textures left out or scaled, and the images the browser could not decode", () => {
    const meta = (textures: { unreadable: number; ktx2: number; scaled: number; overBytes: number; overCount: number }, simplified = 0) => ({ warnings: { unsupported: {}, invalid: 0, booleansSkipped: 0, truncated: 0, damaged: false, textures, simplified } }) as ModelMeta;
    expect(modelWarnings(meta({ unreadable: 0, ktx2: 0, scaled: 0, overBytes: 0, overCount: 0 }), "gltf")).toEqual([]);
    expect(modelWarnings(meta({ unreadable: 1, ktx2: 7, scaled: 2, overBytes: 3, overCount: 4 }, 8), "gltf", 5)).toEqual([
      { key: "model_textures_scaled", count: 2 },
      { key: "model_textures_bytes", count: 3 },
      { key: "model_textures_count", count: 4 },
      { key: "model_textures_unreadable", count: 6 },
      { key: "model_textures_ktx2", count: 7 },
      { key: "model_materials_simplified", count: 8 },
    ]);
  });

  it("hands over buffers that agree with the batches", () => {
    const m = parseIfc(sample("house.ifc"), 6e6);
    const meta = JSON.parse(m.metaJson()) as ModelMeta;
    const positions = m.takePositions();
    const indices = m.takeIndices();
    for (const b of meta.batches) {
      for (const i of indices.subarray(b.index, b.index + b.indices)) expect(i).toBeLessThan(b.vertices);
    }
    expect(positions.length / 3).toBe(meta.batches.reduce((n, b) => n + b.vertices, 0));
    m.free();
  });

  it("reads an STL, and refuses what is not one", () => {
    const m = parseStl(sample("house.stl"), 6e6);
    expect(m.takeIndices().length / 3).toBe(30);
    expect(modelWarnings(JSON.parse(m.metaJson()) as ModelMeta, "stl")).toEqual([]);
    // The format says no unit.
    expect((JSON.parse(m.metaJson()) as ModelMeta).unit).toBeNull();
    m.free();
    const part = parseStl(sample("house.stl"), 10);
    expect(modelWarnings(JSON.parse(part.metaJson()) as ModelMeta, "stl")).toEqual([{ key: "model_partial", count: 1 }]);
    part.free();
    expect(() => parseStl(new Uint8Array([1, 2, 3]), 10)).toThrow("not an STL file");
    expect(() => parseIfc(new TextEncoder().encode("%PDF-1.7"), 10)).toThrow("not a STEP file");
  });

  // A tetrahedron of volume 1/6 with a square face on top: 4 + 2 triangles.
  const obj = "g base\nv 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1 3 2\nf 1 2 4\nf 1 4 3\nf 2 3 4\ng top\nv 0 0 2\nv 1 0 2\nv 1 1 2\nv 0 1 2\nf 5 6 7 8\n";
  const bounds = (m: ReturnType<typeof parseObj>) => (JSON.parse(m.metaJson()) as ModelMeta).bounds;
  /** An OBJ given no file, and no limit on the images. */
  const readObj = (bytes: Uint8Array, maxTriangles: number) => parseObj(bytes, maxTriangles, 0, 0, 0, [], new Uint8Array(), new Uint32Array());

  it("reads an OBJ with its groups as elements, a polygon as triangles", () => {
    const m = readObj(new TextEncoder().encode(obj), 100);
    const meta = JSON.parse(m.metaJson()) as ModelMeta;
    expect(m.takeIndices().length / 3).toBe(6);
    expect(meta.elements.map((e) => e.name)).toEqual(["base", "top"]);
    expect(meta.elements.map((e) => e.ranges[0]![2])).toEqual([12, 6]);
    expect(meta.bounds).toEqual([0, 0, 0, 1, 1, 2]);
    expect(modelWarnings(meta, "obj")).toEqual([]);
    m.free();
    const part = readObj(new TextEncoder().encode(obj), 4);
    expect(modelWarnings(JSON.parse(part.metaJson()) as ModelMeta, "obj")).toEqual([{ key: "model_partial", count: 1 }]);
    part.free();
    expect(() => readObj(new Uint8Array([0, 1, 2]), 10)).toThrow("not an OBJ file");
    expect(bounds(readObj(new TextEncoder().encode("v 0 0 0\nv 1 0 0\nv 0 1 0\nv nan 0 0\nf 1 2 3\nf 1 2 4\n"), 10))).toEqual([0, 0, 0, 1, 1, 0]);
  });

  describe("an OBJ with a material library", () => {
    const text = (s: string) => new TextEncoder().encode(s);
    const obj = text("mtllib m.mtl\nv 0 0 0\nv 1 0 0\nv 1 1 0\nvt 0 0\nvt 1 0\nvt 1 1\nusemtl wall\nf 1/1 2/2 3/3\n");
    const library = text("newmtl wall\nKd 0 0 1\nmap_Kd wall.png\n");
    // The header of a PNG of 4 by 2, all that is read of it before it is decoded.
    const png = new Uint8Array(33);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 4, 0, 0, 0, 2]);
    /** The files as the module takes them: names, bytes end to end, a length each. */
    const given = (...files: [string, Uint8Array][]) => [files.map((f) => f[0]), new Uint8Array(files.flatMap((f) => [...f[1]])), new Uint32Array(files.map((f) => f[1].length))] as const;

    it("names the files it needs: its libraries, then the images those name", () => {
      expect(JSON.parse(objFiles(obj))).toEqual(["m.mtl"]);
      expect(JSON.parse(mtlFiles(...given(["m.mtl", library])))).toEqual(["wall.png"]);
      expect(() => mtlFiles(["m.mtl"], library, new Uint32Array([300]))).toThrow("longer than the bytes given");
    });

    it("hands over the batch's material, the image's bytes and the coordinates turned to start at the top", () => {
      const m = parseObj(obj, 10, 0, 0, 0, ...given(["m.mtl", library], ["wall.png", png]));
      const meta = JSON.parse(m.metaJson()) as ModelMeta;
      expect(meta.batches[0]).toMatchObject({ material: 0, uv: [0, -1], color0: -1 });
      expect(meta.materials![0]).toMatchObject({ alpha: "opaque", doubleSided: true, base: { image: 0, coord: 0, wrapS: "repeat" } });
      expect(meta.images).toEqual([{ mime: "image/png", width: 4, height: 2, decode: [4, 2] }]);
      expect(Array.from(m.takeUvs(0))).toEqual([0, 1, 1, 1, 1, 0]);
      expect(Buffer.from(m.takeImage(0)).equals(png)).toBe(true);
      expect(modelWarnings(meta, "obj")).toEqual([]);
      m.free();
    });

    it("says a library that is not there, and an image", () => {
      const noLibrary = JSON.parse(readObj(obj, 10).metaJson()) as ModelMeta;
      expect(modelWarnings(noLibrary, "obj")).toEqual([{ key: "model_library_missing", count: 1 }]);
      const noImage = JSON.parse(parseObj(obj, 10, 0, 0, 0, ...given(["m.mtl", library])).metaJson()) as ModelMeta;
      expect(modelWarnings(noImage, "obj")).toEqual([{ key: "model_textures_unreadable", count: 1 }]);
      // Its `Kd` is the colour.
      expect(noImage.batches[0]!.color0).toBe(0);
    });
  });

  it("reads a PLY, and a point cloud as points with their colours", () => {
    const ply = "ply\nformat ascii 1.0\nelement vertex 4\nproperty float x\nproperty float y\nproperty float z\nproperty uchar red\nproperty uchar green\nproperty uchar blue\nelement face 1\nproperty list uchar int vertex_indices\nend_header\n0 0 0 255 0 0\n1 0 0 0 255 0\n1 1 0 0 0 255\n0 1 0 9 9 9\n4 0 1 2 3\n";
    const m = parsePly(new TextEncoder().encode(ply), 100, 0);
    expect(m.takeIndices().length / 3).toBe(2);
    // Six corners, each with its vertex's colour: red twice at least, the grey one in both triangles.
    const c = Array.from(m.takeColors());
    const corners = Array.from({ length: 6 }, (_, i) => c.slice(i * 3, i * 3 + 3).join(","));
    expect(corners.filter((k) => k === "255,0,0").length).toBeGreaterThanOrEqual(1);
    expect(corners.filter((k) => k === "9,9,9").length).toBeGreaterThanOrEqual(1);
    expect(new Set(corners)).toEqual(new Set(["255,0,0", "0,255,0", "0,0,255", "9,9,9"]));
    m.free();
    const cloud = "ply\nformat ascii 1.0\nelement vertex 3\nproperty float x\nproperty float y\nproperty float z\nproperty uchar red\nproperty uchar green\nproperty uchar blue\nend_header\n0 0 0 255 0 0\n2 0 0 0 255 0\n0 4 1 0 0 255\n";
    const points = parsePly(new TextEncoder().encode(cloud), 10, 0);
    expect(Array.from(points.takePoints())).toEqual([0, 0, 0, 2, 0, 0, 0, 4, 1]);
    expect(Array.from(points.takePointColors())).toEqual([255, 0, 0, 0, 255, 0, 0, 0, 255]);
    expect(points.takeIndices().length).toBe(0);
    expect(JSON.parse(points.metaJson()).bounds).toEqual([0, 0, 0, 2, 4, 1]);
    points.free();
    // A mesh has no points. The points have a limit of their own (0 lifts it), which the triangles' is not.
    const mesh = parsePly(new TextEncoder().encode(ply), 100, 0);
    expect(mesh.takePoints().length).toBe(0);
    mesh.free();
    const cut = parsePly(new TextEncoder().encode(cloud), 100, 2);
    expect(cut.takePoints().length / 3).toBe(2);
    expect(modelWarnings(JSON.parse(cut.metaJson()) as ModelMeta, "ply")).toEqual([{ key: "model_partial", count: 1 }]);
    cut.free();
    const few = parsePly(new TextEncoder().encode(cloud), 1, 0);
    expect(few.takePoints().length / 3).toBe(3);
    few.free();
    // Not a count of points: none is allowed.
    expect(parsePly(new TextEncoder().encode(cloud), 100, -1).takePoints().length).toBe(0);
    expect(() => parsePly(new TextEncoder().encode("hello"), 10, 0)).toThrow("not a PLY file");
  });

  it("reads a glTF with a transformed node, and refuses one that points at another file", () => {
    const f = new Float32Array([0, 0, 0, 1, 0, 0, 0, 1, 0]);
    const data = Buffer.from(f.buffer).toString("base64");
    const doc = (uri: string, node: string) =>
      JSON.stringify({
        asset: { version: "2.0" },
        buffers: [{ uri, byteLength: 36 }],
        bufferViews: [{ buffer: 0, byteLength: 36 }],
        accessors: [{ bufferView: 0, componentType: 5126, count: 3, type: "VEC3" }],
        meshes: [{ primitives: [{ attributes: { POSITION: 0 } }] }],
        nodes: [{ mesh: 0, ...JSON.parse(node) }],
        scenes: [{ nodes: [0] }],
      });
    const m = parseGltf(new TextEncoder().encode(doc(`data:application/octet-stream;base64,${data}`, '{"translation":[10,0,0],"scale":[2,2,2]}')), 10, 0, 0, 0);
    expect((JSON.parse(m.metaJson()) as ModelMeta).bounds).toEqual([10, 0, 0, 12, 2, 0]);
    m.free();
    expect(() => parseGltf(new TextEncoder().encode(doc("http://example.com/a.bin", "{}")), 10, 0, 0, 0)).toThrow("references external files");
    expect(() => parseGltf(new TextEncoder().encode("{}"), 10, 0, 0, 0)).toThrow("not a glTF file");
  });

  describe("a glTF with textures", () => {
    // A triangle with TEXCOORD_0, material 0 with a base colour map on a PNG that says `w` by `h`.
    const png = (w: number, h: number) => {
      const b = Buffer.alloc(33);
      b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]);
      b.writeUInt32BE(w, 16);
      b.writeUInt32BE(h, 20);
      return b;
    };
    const data = Buffer.concat([Buffer.from(new Float32Array([0, 0, 0, 1, 0, 0, 0, 1, 0]).buffer), Buffer.from(new Float32Array([0, 0, 1, 0, 0, 1]).buffer)]);
    const doc = (image: Buffer) =>
      new TextEncoder().encode(
        JSON.stringify({
          asset: { version: "2.0" },
          buffers: [{ uri: `data:;base64,${data.toString("base64")}`, byteLength: data.length }],
          bufferViews: [{ buffer: 0, byteLength: 36 }, { buffer: 0, byteOffset: 36, byteLength: 24 }],
          accessors: [
            { bufferView: 0, componentType: 5126, count: 3, type: "VEC3" },
            { bufferView: 1, componentType: 5126, count: 3, type: "VEC2" },
          ],
          materials: [{ pbrMetallicRoughness: { baseColorTexture: { index: 0 } } }],
          images: [{ uri: `data:image/png;base64,${image.toString("base64")}` }],
          textures: [{ source: 0 }],
          meshes: [{ primitives: [{ attributes: { POSITION: 0, TEXCOORD_0: 1 }, material: 0 }] }],
          nodes: [{ mesh: 0 }],
          scenes: [{ nodes: [0] }],
        }),
      );

    it("hands over the batch's coordinates and the image's bytes, as the meta says where they are", () => {
      const image = png(16, 8);
      const m = parseGltf(doc(image), 10, 0, 0, 0);
      const meta = JSON.parse(m.metaJson()) as ModelMeta;
      expect(meta.batches[0]).toMatchObject({ material: 0, uv: [0, -1] });
      // Not double sided: the file does not say so.
      expect(meta.materials![0]).toMatchObject({ alpha: "opaque", unlit: false, doubleSided: false, base: { image: 0, coord: 0, wrapS: "repeat", nearest: false, transform: null } });
      expect(meta.images).toEqual([{ mime: "image/png", width: 16, height: 8, decode: [16, 8] }]);
      expect(Array.from(m.takeUvs(0))).toEqual([0, 0, 1, 0, 0, 1]);
      expect(m.takeUvs(1).length).toBe(0);
      expect(Buffer.from(m.takeImage(0)).equals(image)).toBe(true);
      // The bytes go once.
      expect(m.takeImage(0).length).toBe(0);
      m.free();
    });

    it("is held to the limits it is given: 0 lifts each, a number that is none allows nothing", () => {
      const huge = doc(png(60_000, 60_000));
      const read = (bytes: number, size: number, count: number) => JSON.parse(parseGltf(huge, 10, bytes, size, count).metaJson()) as ModelMeta;
      // 14 GB of pixels is past the default's 256 MiB, and no more than none at all.
      const cut = read(256 * 1024 * 1024, 8192, 512);
      expect(cut.images).toEqual([]);
      expect(cut.materials![0]!.base).toBeNull();
      expect(modelWarnings(cut, "gltf")).toEqual([{ key: "model_textures_bytes", count: 1 }]);
      // With no limit on the bytes it is kept, scaled to the longest side allowed.
      const scaled = read(0, 8192, 512);
      expect(scaled.images![0]!.decode).toEqual([8192, 8192]);
      expect(modelWarnings(scaled, "gltf")).toEqual([{ key: "model_textures_scaled", count: 1 }]);
      expect(read(0, 0, 0).images![0]!.decode).toEqual([60_000, 60_000]);
      expect(read(0, 0, -1).images).toEqual([]);
      expect(read(0, Number.NaN, 0).images).toEqual([]);
      expect(read(-1, 0, 0).images).toEqual([]);
    });
  });

  it("reads a glTF whose buffer is a file it is given, by the name the document writes", () => {
    const f = new Float32Array([0, 0, 0, 1, 0, 0, 0, 1, 0]);
    const doc = new TextEncoder().encode(
      JSON.stringify({
        asset: { version: "2.0" },
        buffers: [{ uri: "tri%20one.bin", byteLength: 36 }],
        bufferViews: [{ buffer: 0, byteLength: 36 }],
        accessors: [{ bufferView: 0, componentType: 5126, count: 3, type: "VEC3" }],
        meshes: [{ primitives: [{ attributes: { POSITION: 0 } }] }],
        nodes: [{ mesh: 0, translation: [10, 0, 0] }],
        scenes: [{ nodes: [0] }],
      }),
    );
    expect(JSON.parse(gltfFiles(doc))).toEqual(["tri%20one.bin"]);
    const bin = new Uint8Array(f.buffer);
    // Two files given: the one the document names is the second.
    const files = new Uint8Array([7, 7, 7, ...bin]);
    const m = parseGltfWith(doc, 10, 0, 0, 0, ["other.bin", "tri%20one.bin"], files, new Uint32Array([3, 36]));
    expect((JSON.parse(m.metaJson()) as ModelMeta).bounds).toEqual([10, 0, 0, 11, 1, 0]);
    m.free();
    expect(() => parseGltfWith(doc, 10, 0, 0, 0, ["other.bin"], files, new Uint32Array([3]))).toThrow("references external files");
    expect(() => parseGltfWith(doc, 10, 0, 0, 0, ["tri%20one.bin"], files, new Uint32Array([300]))).toThrow("longer than the bytes given");
    expect(JSON.parse(gltfFiles(new TextEncoder().encode(JSON.stringify({ asset: { version: "2.0" }, buffers: [{ uri: "data:;base64,AAAA", byteLength: 3 }] }))))).toEqual([]);
    // The files of the buffers come first, then the images', once each.
    const withImages = new TextEncoder().encode(JSON.stringify({ asset: { version: "2.0" }, buffers: [{ uri: "a.bin", byteLength: 3 }], images: [{ uri: "t.png" }, { uri: "a.bin" }, { uri: "data:;base64,AAAA" }] }));
    expect(JSON.parse(gltfFiles(withImages))).toEqual(["a.bin", "t.png"]);
  });

  describe("an IFC file opened for its elements' properties", () => {
    const step = (instances: string) =>
      new TextEncoder().encode(
        `ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nDATA;\n#1=IFCSIUNIT(*,.LENGTHUNIT.,.MILLI.,.METRE.);\n#2=IFCUNITASSIGNMENT((#1));\n#3=IFCPROJECT('0proj',$,'P',$,$,$,$,$,#2);\n${instances}\nENDSEC;\nEND-ISO-10303-21;\n`,
      );
    // A wall named with a quote, a backslash and a line break, with one property of each kind a page draws.
    const wall = step(
      "#10=IFCWALL('2wall',$,'Wa\"ll \\\\ ''A''\\X\\0A',$,$,$,$,$,.STANDARD.);\n" +
        "#11=IFCWALLTYPE('3type',$,'Basic',$,$,$,$,$,$,.STANDARD.);\n#12=IFCRELDEFINESBYTYPE('r1',$,$,$,(#10),#11);\n" +
        "#20=IFCPROPERTYSET('p1',$,'Pset',$,(#21));\n#21=IFCPROPERTYSINGLEVALUE('Thickness',$,IFCLENGTHMEASURE(200.),$);\n" +
        "#22=IFCRELDEFINESBYPROPERTIES('r2',$,$,$,(#10),#20);\n" +
        "#30=IFCELEMENTQUANTITY('q1',$,'Qto',$,$,(#31));\n#31=IFCQUANTITYLENGTH('Length',$,$,4500.,$);\n" +
        "#32=IFCRELDEFINESBYPROPERTIES('r3',$,$,$,(#10),#30);\n",
    );

    it("answers for an element by its instance number with the file's texts as JSON, and for none that is not there", () => {
      const m = openIfc(wall);
      const answer = JSON.parse(m.propertiesJson(10, 0)) as Record<string, unknown>;
      expect(answer).toEqual({
        globalId: "2wall",
        class: "IFCWALL",
        name: 'Wa"ll \\ \'A\'\n',
        type: { class: "IFCWALLTYPE", name: "Basic" },
        materials: [],
        sets: [
          { name: "Pset", quantities: false, fromType: false, items: [{ name: "Thickness", value: "200", unit: "mm" }] },
          { name: "Qto", quantities: true, fromType: false, items: [{ name: "Length", value: "4500", unit: "mm" }] },
        ],
        truncated: false,
      });
      // The same file answers again, and for an instance that is not there says nothing.
      expect(JSON.parse(m.propertiesJson(10, 0))).toEqual(answer);
      expect(m.propertiesJson(999, 0)).toBe("null");
      m.free();
    });

    it("holds an answer to the bytes it is given, 0 being no limit and a number that is none allowing nothing", () => {
      const m = openIfc(wall);
      const items = (max: number) => (JSON.parse(m.propertiesJson(10, max)) as { sets: unknown[]; truncated: boolean });
      expect(items(0)).toMatchObject({ truncated: false });
      expect(items(1_000_000).sets).toHaveLength(2);
      // Room for little more than the GlobalId: no set is read.
      const cut = items(10);
      expect(cut).toMatchObject({ sets: [], truncated: true });
      for (const none of [-1, Number.NaN]) expect(items(none)).toMatchObject({ sets: [], truncated: true });
      m.free();
    });

    it("says nothing of an element for a model that was not opened, and has no geometry once it is", () => {
      for (const m of [parseStl(sample("house.stl"), 6e6), parseIfc(wall, 6e6)]) {
        expect(m.propertiesJson(10, 0)).toBe("null");
        m.free();
      }
      const opened = openIfc(wall);
      expect(opened.takeIndices()).toHaveLength(0);
      expect(opened.takePositions()).toHaveLength(0);
      opened.free();
    });

    it("refuses a file that is not an IFC file, as the reading does", () => {
      expect(() => openIfc(new TextEncoder().encode("%PDF-1.7"))).toThrow("not a STEP file");
    });
  });

});
