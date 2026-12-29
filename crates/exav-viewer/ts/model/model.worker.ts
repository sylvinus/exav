// Model reading runs here, so the page never sees the file's entities: only
// finished buffers come back, transferred. A 3MF is read by `threemf.worker.ts`.
import init, { gltfFiles, mtlFiles, objFiles, openIfc, parseGltf, parseGltfWith, parseIfc, parseObj, parsePly, parseStep, parseStl } from "../../wasm/exav_viewer_model.js";

import { serve } from "../core/worker-host.js";
import type { ElementProperties, ModelAnswer, ModelCall, ModelRequest, ModelStats } from "./engine.js";
import { takeModel } from "./pack.js";

let ready: Promise<unknown> | null = null;

/** The model a reader made, which keeps what the figures need. */
type Made = ReturnType<typeof parseIfc>;

/** The files given to a reader as the names, the bytes end to end, and the length of each. */
function joined(files: { name: string; bytes: ArrayBuffer }[] = []): { names: string[]; bytes: Uint8Array; lengths: Uint32Array } {
  const lengths = new Uint32Array(files.map((f) => f.bytes.byteLength));
  const bytes = new Uint8Array(lengths.reduce((a, b) => a + b, 0));
  let at = 0;
  for (const f of files) {
    bytes.set(new Uint8Array(f.bytes), at);
    at += f.bytes.byteLength;
  }
  return { names: files.map((f) => f.name), bytes, lengths };
}

/** The reader of `r`'s kind; the limits that kind has are required. */
function read(r: ModelRequest, bytes: Uint8Array): Made {
  switch (r.kind) {
    case "ifc":
      return parseIfc(bytes, r.maxTriangles);
    case "step":
      if (r.maxParts === undefined) throw new Error("a STEP read needs maxParts");
      return parseStep(bytes, r.maxTriangles, r.maxParts);
    case "stl":
      return parseStl(bytes, r.maxTriangles);
    case "obj": {
      if (!r.textures) throw new Error("an OBJ read needs the limits of its textures");
      const { maxTextureBytes, maxTextureSize, maxTextures } = r.textures;
      const files = joined(r.files);
      return parseObj(bytes, r.maxTriangles, maxTextureBytes, maxTextureSize, maxTextures, files.names, files.bytes, files.lengths);
    }
    case "ply":
      // No limit is asked for by 0, never by leaving it out.
      if (r.maxPoints === undefined) throw new Error("a PLY read needs maxPoints");
      return parsePly(bytes, r.maxTriangles, r.maxPoints);
    case "gltf": {
      if (!r.textures) throw new Error("a glTF read needs the limits of its textures");
      const { maxTextureBytes, maxTextureSize, maxTextures } = r.textures;
      if (!r.files?.length) return parseGltf(bytes, r.maxTriangles, maxTextureBytes, maxTextureSize, maxTextures);
      const files = joined(r.files);
      return parseGltfWith(bytes, r.maxTriangles, maxTextureBytes, maxTextureSize, maxTextures, files.names, files.bytes, files.lengths);
    }
    case "3mf":
      throw new Error("a 3MF is read by its own module");
  }
}

/** The names of the files a model needs: a glTF's buffers and images, an OBJ's libraries, then the images of the libraries given. */
function listed(r: ModelRequest, bytes: Uint8Array): string[] {
  if (r.kind === "obj") {
    if (!r.files?.length) return JSON.parse(objFiles(bytes)) as string[];
    const files = joined(r.files);
    return JSON.parse(mtlFiles(files.names, files.bytes, files.lengths)) as string[];
  }
  return JSON.parse(gltfFiles(bytes)) as string[];
}

// What this worker keeps for the page's later questions. After an STL, OBJ,
// PLY or glTF is read: its points and triangles, until the page asks for
// the figures, which it does after showing the model (they take a sort of the
// corners). After an IFC file is opened (by a worker other than the one that
// read it, whose memory the reading made large): the file, indexed, to answer
// for each element the page asks about. It goes with the worker, which the
// page stops when the model is closed.
let kept: Made | null = null;

serve<ModelCall, ModelAnswer>(async (r) => {
  const started = performance.now();
  ready ??= init();
  await ready;
  if ("properties" in r) {
    // A worker that was replaced after a trap has no file: nothing to say.
    return { value: { properties: kept ? (JSON.parse(kept.propertiesJson(r.properties, r.maxBytes)) as ElementProperties | null) : null } };
  }
  if ("open" in r) {
    kept?.free();
    kept = null;
    kept = openIfc(new Uint8Array(r.bytes));
    return { value: { opened: true } };
  }
  if ("measure" in r) {
    const model = kept;
    kept = null;
    if (!model) return { value: { stats: null } };
    try {
      return { value: { stats: JSON.parse(model.statsJson()) as ModelStats | null } };
    } finally {
      model.free();
    }
  }
  kept?.free();
  kept = null;
  const bytes = new Uint8Array(r.bytes);
  if (r.list) return { value: { files: listed(r, bytes) } };
  const model = read(r, bytes);
  let packed: ReturnType<typeof takeModel>;
  try {
    packed = takeModel(model, performance.now() - started);
  } catch (error) {
    model.free();
    throw error;
  }
  const { out, transfer } = packed;
  if (r.kind === "ifc") {
    // The page opens the file in another worker, and stops this one, with all
    // that the reading took. The bytes go back to it without a copy.
    model.free();
    out.file = r.bytes;
    transfer.push(r.bytes);
  } else if (r.kind === "step") {
    // Nothing is asked of a STEP later.
    model.free();
  } else {
    // What the figures need stays.
    kept = model;
  }
  return { value: out, transfer };
});
