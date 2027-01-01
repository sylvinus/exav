/**
 * `@exav/viewer/model`: an STL (ASCII or binary), Wavefront OBJ, Stanford
 * PLY (ASCII or binary), glTF 2.0 (`.gltf`, `.glb`) or 3MF mesh read by exav's own
 * engine (exav-render, compiled to WebAssembly) in a worker, drawn with
 * three.js (a peer dependency), lit by an environment, standing on a shadow
 * catcher. Orbit, pan, zoom (pointer or keyboard, see `./scene.ts`), and the
 * triangle count. Nothing is fetched: the buffers of a `.gltf` that are other
 * files, and the material libraries and images of an OBJ, are read from the
 * files around it (`ViewerFile.tree`), up to `maxBufferBytes`, and a glTF mesh
 * whose buffer is not among them is refused.
 *
 * Pictures (`controllers.pictures`, one page) are drawn again from the
 * geometry at any size, by a renderer off screen, and the viewport is the
 * camera in view. Both speak of a camera (`CameraRegion`) in the file's own
 * coordinates, see `ModelFrame` in `./camera.ts`: `up` defaults to Z for the
 * files shown Z up (STL and 3MF by default, see `zUp`), else Y.
 */
import { MATCHERS } from "../core/formats.js";
import type { ArrowKeys } from "../core/keys.js";
import type { CanvasWheel } from "../core/wheel.js";
import type { BuiltinPlugin } from "../core/types.js";

export interface ModelOptions {
  /**
   * The arrows a focused model takes to turn its view: "all" (default), or
   * "vertical", Up and Down only, so that Left and Right go to the page (a
   * `ViewerDialog`'s previous and next). Shift and an arrow, `+`, `-` and `0`
   * stay with the model.
   */
  arrowKeys?: ArrowKeys;
  /**
   * Whether a focused model takes keys at all (arrows, `+`, `-`, `0`).
   * Default true. False: it takes none, so a host keeps its own, and it is not
   * a tab stop (it would take the focus and do nothing with it); the pointer
   * and the wheel work as before.
   */
  keyboard?: boolean;
  /**
   * What a plain wheel or two-finger scroll does: "zoom" about the pointer
   * (default), "pan" the view, or "page": nothing, so that the page scrolls.
   * Ctrl or ⌘ with the wheel (a trackpad pinch) zooms with every value.
   */
  wheel?: CanvasWheel;
  /** Mesh colour when the file carries none. Default 0xbfc9d7. */
  surface?: number;
  /**
   * Whether the file's up axis is Z, and three.js is Y-up. Default true for
   * STL, false for OBJ, PLY and glTF.
   */
  zUp?: boolean;
  /** How long reading may take before the engine is stopped. Default 120_000 (ms); 0: no time limit. */
  timeoutMs?: number;
  /**
   * Most triangles read; past them the rest of the file is left out and the
   * `model_partial` warning shown. Default 6_000_000.
   */
  maxTriangles?: number;
  /**
   * PLY only: the most points of a point cloud (a file without faces); past
   * them the rest of the file is left out and the `model_partial` warning
   * shown. The points do not count against `maxTriangles`. Default
   * 20_000_000; 0: no limit.
   */
  maxPoints?: number;
  /**
   * glTF, OBJ and 3MF: the most bytes the files a model reads besides its own
   * may come to: the buffer and image files of a `.gltf` and the material
   * libraries and images of an OBJ, read from the files around it, and the
   * texture parts of a 3MF, inflated from its package. Past it the files left
   * are not read: the glTF mesh that needs a buffer is refused, and a map
   * whose image is missing is drawn without it. Default 1_073_741_824 (1
   * GiB); 0: no limit.
   */
  maxBufferBytes?: number;
  /**
   * glTF, OBJ and 3MF: the most bytes that the decoded textures of a model may come to,
   * as RGBA (four bytes a pixel, after any scaling to `maxTextureSize`).
   * Checked from each image's header, before the browser decodes anything: an
   * image that would take more than this alone, decoded at the size it has, is
   * not decoded, and the textures that would take the total past it are left
   * out, the ones that colour the surface first. What is left out is drawn
   * without the map, with the `model_textures_bytes` warning. Default
   * 268_435_456 (256 MiB); 0: no limit.
   */
  maxTextureBytes?: number;
  /**
   * glTF, OBJ and 3MF: the longest side, in pixels, a decoded texture may have; a
   * larger image is scaled down to it as it is decoded, with the
   * `model_textures_scaled` warning. Default 8_192; 0: no limit.
   */
  maxTextureSize?: number;
  /**
   * glTF, OBJ and 3MF: the most textures (images) of a model. The rest are left out,
   * the ones that colour the surface kept first, with the
   * `model_textures_count` warning. Default 512; 0: no limit.
   */
  maxTextures?: number;
  /**
   * Testing and tuning: the biggest tile (px a side) a picture
   * (`controllers.pictures`) is drawn in. Never more than the GPU allows
   * (and 2048); a picture needing more than 4096 tiles is refused.
   */
  rasterTile?: number;
  /**
   * Testing and tuning: pixels drawn along a side for each pixel of a picture,
   * 1 to 8. Default 1 where the GPU antialiases, else 2.
   */
  rasterSupersample?: number;
}

/** Of the models that `models.ts` loads. */
const prefetch = () => import("./models.js").then((m) => m.prefetch());

export function stl(options: ModelOptions = {}): BuiltinPlugin<ModelOptions> {
  return {
    id: "stl",
    match: MATCHERS.stl,
    capabilities: ["info", "pictures", "viewport"],
    options,
    load: () => import("./models.js").then((m) => m.rendererFor("stl")),
    prefetch,
  };
}

/**
 * Wavefront OBJ: vertex colours, groups, and the material libraries (`.mtl`)
 * it names, read with their images from the files around it
 * (`ViewerFile.tree`): `Kd` or `map_Kd` on the `vt` coordinates, and `d` or
 * `Tr` for the opacity. A library that is not there is the
 * `model_library_missing` warning, and the model is drawn in one colour; an
 * image that is not there, the `model_textures_unreadable` one. Both sides of
 * the faces are drawn.
 */
export function obj(options: ModelOptions = {}): BuiltinPlugin<ModelOptions> {
  return {
    id: "obj",
    match: MATCHERS.obj,
    capabilities: ["info", "pictures", "viewport"],
    options,
    load: () => import("./models.js").then((m) => m.rendererFor("obj")),
    prefetch,
  };
}

/** Stanford PLY: a mesh, or a point cloud (no faces) drawn as points, up to `maxPoints`. */
export function ply(options: ModelOptions = {}): BuiltinPlugin<ModelOptions> {
  return {
    id: "ply",
    match: MATCHERS.ply,
    capabilities: ["info", "pictures", "viewport"],
    options,
    load: () => import("./models.js").then((m) => m.rendererFor("ply")),
    prefetch,
  };
}

/**
 * 3MF: the objects the build items reach, with their transforms, components,
 * unit and base material colours (the core specification), the colours of the
 * materials extension's colour groups and textures (`texture2d`,
 * `texture2dgroup`: PNG, JPEG or WebP parts of the package, read within
 * `maxBufferBytes` and the texture limits), and the objects that the production
 * extension keeps in other model parts of the package, as slicers write them.
 * The other extensions (slices, beam lattices and the rest) are left
 * out and counted in `warnings`. The model parts of the package may inflate,
 * together, to `ViewerConfig.maxExtractedBytes`: a part left out for that is a
 * model read in part. Both sides of the triangles are drawn.
 */
export function threemf(options: ModelOptions = {}): BuiltinPlugin<ModelOptions> {
  return {
    id: "3mf",
    match: MATCHERS["3mf"],
    capabilities: ["info", "pictures", "viewport"],
    options,
    load: () => import("./threemf.js").then((m) => m.rendererFor("3mf")),
    prefetch: () => import("./threemf.js").then((m) => m.prefetch()),
  };
}

/**
 * glTF 2.0, `.gltf` and `.glb`, with its materials: one draw for each, with
 * the base colour, emissive, normal, occlusion and metallic-roughness maps
 * (PNG, JPEG and WebP images) on their texture coordinates, `KHR_texture_transform`,
 * alpha (opaque, mask and blend), `KHR_materials_unlit` and `doubleSided` (a
 * material that is not double sided, the default one included, hides the back
 * of its triangles); animations are not read. The buffers of a `.gltf` are embedded as `data:` URIs or files among the
 * files around it (`ViewerFile.tree`); one that is neither is an error, and an
 * image file that is not there is a map left out. The images are held to
 * `maxTextureBytes`, `maxTextureSize` and `maxTextures`.
 */
export function gltf(options: ModelOptions = {}): BuiltinPlugin<ModelOptions> {
  return {
    id: "gltf",
    match: MATCHERS.gltf,
    capabilities: ["info", "pictures", "viewport"],
    options,
    load: () => import("./models.js").then((m) => m.rendererFor("gltf")),
    prefetch,
  };
}
