// What the model workers (`model.worker.ts`, `threemf.worker.ts`) share: the
// buffers of a wasm `Model`, taken out and made ready to be transferred.
import type { ModelMeta, ParsedModel } from "./engine.js";

/** Sets of texture coordinates a model may carry: exav-render's `mesh::UV_SETS`. */
export const UV_SETS = 2;

/** The part of a wasm module's `Model` that this reads; both modules' classes have it. */
export interface WasmModel {
  takePositions(): Float32Array;
  takeNormals(): Float32Array;
  takeIndices(): Uint32Array;
  takeEdges(): Float32Array;
  takeColors(): Uint8Array;
  takeUvs(set: number): Float32Array;
  takeImage(index: number): Uint8Array;
  takePoints(): Float32Array;
  takePointColors(): Uint8Array;
  metaJson(): string;
  free(): void;
}

/**
 * The model's buffers, moved out of the wasm `Model` into arrays of their own,
 * and the list of the ones to transfer. `file`, for IFC, is added by the caller.
 */
export function takeModel(model: WasmModel, parseMs: number): { out: ParsedModel; transfer: ArrayBuffer[] } {
  const meta = JSON.parse(model.metaJson()) as ModelMeta;
  const out: ParsedModel = {
    positions: model.takePositions(),
    normals: model.takeNormals(),
    indices: model.takeIndices(),
    edges: model.takeEdges(),
    colors: model.takeColors(),
    uvs: Array.from({ length: UV_SETS }, (_, set) => model.takeUvs(set)),
    images: (meta.images ?? []).map((_, i) => model.takeImage(i)),
    points: model.takePoints(),
    pointColors: model.takePointColors(),
    meta,
    parseMs,
  };
  const transfer = [out.positions, out.normals, out.indices, out.edges, out.colors, ...out.uvs, ...out.images, out.points, out.pointColors].map((a) => a.buffer as ArrayBuffer);
  return { out, transfer };
}
