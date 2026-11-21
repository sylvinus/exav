// 3MF reading runs here, in a module of its own that only a 3MF loads, so that
// the page never sees the file's entities: only finished buffers come back,
// transferred. Everything else a model can be is read by `model.worker.ts`.
import init, { parseThreemf } from "../../wasm/exav_viewer_threemf.js";

import { serve } from "../core/worker-host.js";
import type { ModelAnswer, ModelCall, ModelStats } from "./engine.js";
import { takeModel } from "./pack.js";

let ready: Promise<unknown> | null = null;

// The points and triangles of the model read, until the page asks for the
// figures, which it does after showing the model (they take a sort of the
// corners).
let kept: ReturnType<typeof parseThreemf> | null = null;

serve<ModelCall, ModelAnswer>(async (r) => {
  const started = performance.now();
  ready ??= init();
  await ready;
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
  if ("properties" in r || "open" in r || r.kind !== "3mf" || r.list) throw new Error("this module reads 3MF files only");
  kept?.free();
  kept = null;
  // No limit is asked for by 0, never by leaving it out.
  if (r.maxPartBytes === undefined || r.maxImageBytes === undefined) throw new Error("a 3MF read needs maxPartBytes and maxImageBytes");
  if (!r.textures) throw new Error("a 3MF read needs the limits of its textures");
  const { maxTextureBytes, maxTextureSize, maxTextures } = r.textures;
  const model = parseThreemf(new Uint8Array(r.bytes), r.maxTriangles, r.maxPartBytes, r.maxImageBytes, maxTextureBytes, maxTextureSize, maxTextures);
  try {
    const { out, transfer } = takeModel(model, performance.now() - started);
    // What the figures need stays.
    kept = model;
    return { value: out, transfer };
  } catch (error) {
    model.free();
    throw error;
  }
});
