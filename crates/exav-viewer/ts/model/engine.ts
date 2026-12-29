/**
 * The model engine: exav-render's IFC, STEP, STL, OBJ, PLY and glTF readers in
 * a worker (`exav_viewer_model.wasm`), and its 3MF reader in another
 * (`exav_viewer_threemf.wasm`), which send back finished vertex buffers,
 * transferred rather than copied. Shared by `@exav/viewer/ifc`,
 * `@exav/viewer/step` and `@exav/viewer/model`.
 */
import { createWorkerHost, type WorkerHost } from "../core/worker-host.js";

/** exav-render's `DEFAULT_MAX_TRIANGLES`: about 330 MB of buffers. */
export const DEFAULT_MAX_TRIANGLES = 6_000_000;
/** exav-render's `step::DEFAULT_MAX_PARTS`: occurrences of parts and assemblies. */
export const DEFAULT_MAX_PARTS = 100_000;
/** exav-render's `ply::DEFAULT_MAX_POINTS`: 12 bytes a point, and as many more with colours. */
export const DEFAULT_MAX_POINTS = 20_000_000;
/** exav-render's `DEFAULT_MAX_TEXTURE_BYTES`: the decoded RGBA of all a model's textures, 256 MiB. */
export const DEFAULT_MAX_TEXTURE_BYTES = 256 * 1024 * 1024;
/** exav-render's `DEFAULT_MAX_TEXTURE_SIZE`: the longest side of a decoded texture, in pixels. */
export const DEFAULT_MAX_TEXTURE_SIZE = 8192;
/** exav-render's `DEFAULT_MAX_TEXTURES`. */
export const DEFAULT_MAX_TEXTURES = 512;
/** A damaged file can declare counts that keep the reader busy. */
export const DEFAULT_TIMEOUT_MS = 120_000;
/** exav-render's `DEFAULT_MAX_BYTES` of an element's properties: 256 KiB of names and values. */
export const DEFAULT_MAX_PROPERTY_BYTES = 262_144;

/** What the engine reads. */
export type ModelKind = "ifc" | "step" | "stl" | "obj" | "ply" | "gltf" | "3mf";

/** What the model's textures may take (`ModelOptions`): each 0 for no limit. Required for glTF, OBJ and 3MF. */
export interface TextureLimits {
  maxTextureBytes: number;
  maxTextureSize: number;
  maxTextures: number;
}

export interface ModelRequest {
  kind: ModelKind;
  bytes: ArrayBuffer;
  maxTriangles: number;
  /**
   * 3MF: the most bytes the model parts of the package (the root and the
   * others it names) may hold together once inflated, the viewer's
   * `maxExtractedBytes`; 0 for no limit. Required for 3MF.
   */
  maxPartBytes?: number;
  /**
   * 3MF: the most bytes the texture parts of the package may hold together
   * once inflated, the viewer's `maxBufferBytes`; 0 for no limit. Required for
   * 3MF.
   */
  maxImageBytes?: number;
  /** STEP: the most occurrences of parts and assemblies placed, 0 for no limit. Required for STEP. */
  maxParts?: number;
  /** PLY: the most points of a cloud, 0 for no limit. Required for PLY. */
  maxPoints?: number;
  /** glTF, OBJ and 3MF: the limits of the images, checked from their headers. Required for them. */
  textures?: TextureLimits;
  /**
   * glTF and OBJ: the files its buffers, material libraries and images are
   * in, by the name the document writes them. With `list`, nothing is read:
   * the answer is the names (`{ files }`) of the files to ask the tree for. For
   * a glTF, its buffers and images. For an OBJ, its material libraries when no
   * file is given, else the images of the libraries given as `files`.
   */
  files?: { name: string; bytes: ArrayBuffer }[];
  list?: boolean;
}

/**
 * Asked of the worker that read an STL, OBJ, PLY or glTF, after the model came:
 * the figures of the triangles it kept (`{ stats }`, null when it has none).
 * They are not made with the model, so that it is shown first.
 */
export interface FiguresRequest {
  kind: ModelKind;
  measure: true;
}

/**
 * Asked of a worker other than the one that read an IFC file (that one holds
 * the memory of the reading, which is several times the file's, and is
 * stopped once the model is shown): to keep `bytes`, the file it handed back
 * (`ParsedModel.file`), indexed, for `PropertiesRequest`s. The worker keeps
 * it until it is stopped.
 */
export interface OpenRequest {
  kind: "ifc";
  open: true;
  bytes: ArrayBuffer;
}

/**
 * Asked of the worker that opened an IFC file, for each element tapped: what
 * the file says of the element `properties` (its `id` among the elements of
 * the model's meta, a STEP instance number), its names and values within
 * `maxBytes` (0: no limit).
 */
export interface PropertiesRequest {
  kind: "ifc";
  properties: number;
  maxBytes: number;
}

/** The worker's answer for an element: the file's own texts. */
export interface ElementProperties {
  globalId: string;
  class: string;
  name: string;
  type: { class: string; name: string } | null;
  materials: string[];
  sets: { name: string; quantities: boolean; fromType: boolean; items: { name: string; value: string; unit: string }[] }[];
  truncated: boolean;
}

/** What the engine answers: the model, for a `list` request the files a glTF or an OBJ names, the figures, that an IFC file is open, or an element's properties (null when the file is not there to ask). */
export type ModelAnswer = ParsedModel | { files: string[] } | { stats: ModelStats | null } | { opened: true } | { properties: ElementProperties | null };

/** Everything the engine is asked. */
export type ModelCall = ModelRequest | FiguresRequest | OpenRequest | PropertiesRequest;

/** One class and colour's part of the buffers; offsets in vertices, indices and edge vertices. */
export interface BatchMeta {
  class: string;
  /** RGBA in 0..1 (sRGB), or null when the file gives none. */
  color: [number, number, number, number] | null;
  /** IFC: index into `nodes` of the storey all its elements are in, null for none. */
  storey?: number | null;
  vertex: number;
  vertices: number;
  index: number;
  indices: number;
  edge: number;
  edges: number;
  /** Byte offset of its per-vertex RGB in `colors`, -1 for none. */
  color0: number;
  /** glTF, OBJ and 3MF: index into `materials` of what it is drawn with, null for the plain material (the vertex colours say it all, both sides are drawn). */
  material?: number | null;
  /** glTF, OBJ and 3MF: where its texture coordinates of each set start in `ParsedModel.uvs[set]`, in vertices; -1 for none. */
  uv?: [number, number];
}

/** A texture: an image seen through a sampler, a set of coordinates and a transform of them. */
export interface MapMeta {
  /** Index into `images`. */
  image: number;
  /** The set of texture coordinates it is on. */
  coord: number;
  wrapS: "repeat" | "mirror" | "clamp";
  wrapT: "repeat" | "mirror" | "clamp";
  nearest: boolean;
  /** `[a, b, c, d, e, f]`: (u, v) goes to (a u + b v + c, d u + e v + f). Null for no transform. */
  transform: [number, number, number, number, number, number] | null;
}

/** What a material of a glTF, OBJ or 3MF comes to once its colour factor is in the vertices' colours; its colours are linear. */
export interface MaterialMeta {
  alpha: "opaque" | "mask" | "blend";
  cutoff: number;
  opacity: number;
  unlit: boolean;
  /** Whether both sides of a triangle are drawn; else the back is hidden. */
  doubleSided: boolean;
  emissive: [number, number, number];
  /** Whether `metallic` and `roughness` are the file's; else the viewer has a look of its own. */
  pbr: boolean;
  /** Factors, which a metal and rough map is multiplied by. */
  metallic: number;
  roughness: number;
  /** A specular and glossiness material with maps, converted to metal and rough texel by texel. */
  specGloss: { specular: [number, number, number]; glossiness: number; map: MapMeta | null } | null;
  ior: number | null;
  specular: { factor: number; color: [number, number, number]; map: MapMeta | null; colorMap: MapMeta | null } | null;
  clearcoat: { factor: number; roughness: number; map: MapMeta | null; roughnessMap: MapMeta | null; normal: MapMeta | null; normalScale: number } | null;
  base: MapMeta | null;
  emissiveMap: MapMeta | null;
  normal: MapMeta | null;
  normalScale: number;
  occlusion: MapMeta | null;
  occlusionStrength: number;
  metalRough: MapMeta | null;
}

/** An image the model's maps are made of, to decode at `decode`. */
export interface ImageMeta {
  mime: string;
  /** The size its header declares. */
  width: number;
  height: number;
  /** The size to decode it to: its own, or smaller when past `maxTextureSize`. */
  decode: [number, number];
}

export interface ElementMeta {
  id: number;
  globalId: string;
  class: string;
  name: string;
  /** Index into `nodes`. */
  node: number | null;
  /** IFC: index into `nodes` of its building storey, null when it is in none. */
  storey?: number | null;
  /** [batch, first index, index count]. */
  ranges: [number, number, number][];
}

/**
 * What the STL, OBJ, PLY, glTF and 3MF readers measure on the triangles read, in
 * the units of the file's coordinates.
 */
export interface ModelStats {
  /** Triangles of the file that were read: the drawn ones and the ones of no area. */
  triangles: number;
  /** Of them, the ones of no area: not drawn, but they join the triangles around them, so the edges and the volume are the file's. */
  noArea: number;
  /** Distinct points among their corners. */
  vertices: number;
  area: number;
  /** Null unless the surface is closed: every edge shared by two facets that agree on the outside. */
  volume: number | null;
  /** Pieces, two being one when they share a vertex. */
  shells: number;
  /** Edges of a single facet. */
  openEdges: number;
  /** Edges of more than two facets. */
  nonManifoldEdges: number;
  /** Edges along which two facets run the same way: they disagree on which side is out. */
  flippedEdges: number;
  /** The file holds more triangles than were read: these are the figures of what was read. */
  partial: boolean;
}

export interface ModelMeta {
  origin: [number, number, number];
  /** min xyz, max xyz, relative to `origin`. */
  bounds: [number, number, number, number, number, number] | null;
  /**
   * IFC: the box to frame the view by, in the same terms as `bounds`: around
   * the elements, less any left far from the rest. Null for the other
   * formats, and for a model without elements.
   */
  framing: [number, number, number, number, number, number] | null;
  /** 3MF: the unit the file's coordinates are in and its size in metres; null for the formats that do not say. */
  unit?: { name: string; metres: number } | null;
  batches: BatchMeta[];
  elements: ElementMeta[];
  /** glTF, OBJ and 3MF: what the batches are drawn with. */
  materials?: MaterialMeta[];
  /** glTF, OBJ and 3MF: the images of the maps, those the limits allow, and `ParsedModel.images` holds their bytes. */
  images?: ImageMeta[];
  /** `elevation`: a storey's, in metres. */
  nodes: { id: number; class: string; name: string; parent: number | null; elevation?: number | null }[];
  warnings: {
    unsupported: Record<string, number>;
    invalid: number;
    booleansSkipped: number;
    truncated: number;
    /** STEP and IFC: faces too intricate to draw exactly. */
    inexactFaces?: number;
    damaged: boolean;
    /** OBJ: the material libraries the file names that were not found, in a file that uses materials. */
    libraries?: number;
    /** glTF, OBJ and 3MF: images that cannot be used, scaled down to `maxTextureSize`, and left out for `maxTextureBytes` and `maxTextures`. */
    textures?: { unreadable: number; ktx2: number; scaled: number; overBytes: number; overCount: number };
    /** glTF: materials with an effect that is not drawn. */
    simplified?: number;
  };
}

export interface ParsedModel {
  positions: Float32Array;
  normals: Float32Array;
  indices: Uint32Array;
  edges: Float32Array;
  colors: Uint8Array;
  /** glTF, OBJ and 3MF: the texture coordinates of each set, uv per vertex, batch after batch. Empty for the other formats. */
  uvs: Float32Array[];
  /** glTF, OBJ and 3MF: the bytes of each of `meta.images`, as the file holds them. */
  images: Uint8Array[];
  /** A point cloud (PLY without faces): xyz per point, relative to `meta.origin`; empty for any other model. */
  points: Float32Array;
  /** RGB per point (sRGB bytes) when the file colours them; else empty. */
  pointColors: Uint8Array;
  meta: ModelMeta;
  parseMs: number;
  /** IFC: the bytes that were sent, handed back (transferred) to be opened for the elements' properties. */
  file?: ArrayBuffer;
}

/**
 * The request to read `bytes` as `kind`. A 3MF is a ZIP package: its model
 * parts may inflate to `maxExtractedBytes` together, as the members of a
 * package may (0 for no limit), and its texture parts to `maxBufferBytes`
 * together. The files are the buffers and images of a glTF, and the material
 * libraries and images of an OBJ.
 */
export function modelRequest(o: {
  kind: ModelKind;
  bytes: ArrayBuffer;
  maxTriangles: number;
  files?: { name: string; bytes: ArrayBuffer }[];
  maxExtractedBytes: number;
  maxBufferBytes: number;
  maxPoints: number;
  maxTextureBytes: number;
  maxTextureSize: number;
  maxTextures: number;
}): ModelRequest {
  const { kind, bytes, maxTriangles, files, maxExtractedBytes, maxBufferBytes, maxPoints, maxTextureBytes, maxTextureSize, maxTextures } = o;
  return {
    kind,
    bytes,
    maxTriangles,
    ...(files?.length && { files }),
    ...(kind === "3mf" && { maxPartBytes: maxExtractedBytes, maxImageBytes: maxBufferBytes }),
    ...(kind === "ply" && { maxPoints }),
    ...((kind === "gltf" || kind === "obj" || kind === "3mf") && { textures: { maxTextureBytes, maxTextureSize, maxTextures } }),
  };
}

/** The engine in the worker `start` makes: `modelWorker`, or `threemfWorker` for a 3MF, which has a worker and a wasm module of its own that no other model loads. */
export function createModelEngine(start: () => Worker): WorkerHost<ModelCall, ModelAnswer> {
  return createWorkerHost<ModelCall, ModelAnswer>(start);
}

/** exav-render's `threemf::OTHER_OBJECT`: the key, in a 3MF's `warnings.unsupported`, of the objects of type "other" that a component names. */
const OTHER_OBJECT = "other-object";
/** exav-render's `step::ANNOTATIONS`: the key, in a STEP's `warnings.unsupported`, of its dimensions, tolerances and notes. */
const ANNOTATIONS = "annotations";

/**
 * What is missing from the picture, for the `warnings` controller.
 * `undecoded`: the images the browser could not decode, which come to the
 * ones the reader found unusable.
 */
export function modelWarnings(meta: ModelMeta, kind: ModelKind, undecoded = 0): { key: string; count: number }[] {
  const w = meta.warnings;
  // The objects of type "other" are said apart: they are not geometry of a kind this reader cannot draw.
  const others = w.unsupported[OTHER_OBJECT] ?? 0;
  const annotations = w.unsupported[ANNOTATIONS] ?? 0;
  const unsupported = Object.values(w.unsupported).reduce((a, b) => a + b, 0) - others - annotations;
  const t = w.textures;
  const unreadable = (t?.unreadable ?? 0) + undecoded;
  const libraries = w.libraries ?? 0;
  const inexact = w.inexactFaces ?? 0;
  const ktx2 = t?.ktx2 ?? 0;
  const simplified = w.simplified ?? 0;
  return [
    ...(w.truncated > 0 ? [kind === "ifc" || kind === "step" ? { key: "model_truncated", count: w.truncated } : { key: "model_partial", count: 1 }] : []),
    ...(inexact > 0 ? [{ key: "model_inexact_faces", count: inexact }] : []),
    ...(unsupported > 0 ? [{ key: "model_unsupported", count: unsupported }] : []),
    ...(annotations > 0 ? [{ key: "model_annotations", count: 1 }] : []),
    ...(others > 0 ? [{ key: "model_other_objects", count: others }] : []),
    ...(w.damaged ? [{ key: "model_damaged", count: 1 }] : []),
    ...(libraries > 0 ? [{ key: "model_library_missing", count: libraries }] : []),
    ...(t && t.scaled > 0 ? [{ key: "model_textures_scaled", count: t.scaled }] : []),
    ...(t && t.overBytes > 0 ? [{ key: "model_textures_bytes", count: t.overBytes }] : []),
    ...(t && t.overCount > 0 ? [{ key: "model_textures_count", count: t.overCount }] : []),
    ...(unreadable > 0 ? [{ key: "model_textures_unreadable", count: unreadable }] : []),
    ...(ktx2 > 0 ? [{ key: "model_textures_ktx2", count: ktx2 }] : []),
    ...(simplified > 0 ? [{ key: "model_materials_simplified", count: simplified }] : []),
  ];
}
