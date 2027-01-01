/**
 * `@exav/viewer/ifc`: IFC models (IFC2X3, IFC4, IFC4X3) read and meshed by
 * exav's own engine (exav-render, Rust compiled to WebAssembly) in a
 * worker, drawn with three.js (a peer dependency). Categories can be
 * hidden, and so can building storeys (`controllers.storeys`, when the model
 * has two or more with something in them), and a tapped element says what it
 * is and where, then what the file says of it: its GlobalId, type, materials,
 * property sets and quantities (`Selection.details`). The engine keeps the
 * file, indexed, while the model is open to answer for each element, and lets
 * it go when the model is closed.
 *
 * Pictures (`controllers.pictures`, one page: the model) are drawn again from
 * the geometry at any size, by a renderer off screen, and the viewport is the
 * camera in view. Both speak of a camera (`CameraRegion`) in the IFC's own
 * coordinates (metres, Z up: `up` defaults to (0, 0, 1)), see `ModelFrame` in
 * `../model/camera.ts`. A picture shows what the viewer shows (hidden
 * categories stay hidden) and not its floor grid or selection.
 */
import { MATCHERS } from "../core/formats.js";
import type { ArrowKeys } from "../core/keys.js";
import type { CanvasWheel } from "../core/wheel.js";
import type { BuiltinPlugin } from "../core/types.js";

export interface IfcOptions {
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
  /** Default "light". */
  ground?: "light" | "dark";
  /** Default { light: "#ffffff", dark: "#212830" }. */
  colors?: { light: string; dark: string };
  /** Selection colour. Default "#0284c7". */
  highlight?: string;
  /**
   * How long reading the model may take before the engine is stopped and
   * the file reported unreadable. Default 120_000 (ms); 0: no time limit.
   */
  timeoutMs?: number;
  /**
   * Most triangles the model may produce. Past it the remaining elements
   * are left out and the `model_truncated` warning shown. Default
   * 6_000_000: about 330 MB of vertex buffers. Lower it for
   * memory-constrained devices.
   */
  maxTriangles?: number;
  /**
   * The most bytes of names and values the file may say of a tapped element
   * (`Selection.details`): its property sets and quantities, type and
   * materials. Past it the lists are cut and `truncated` is set. Default
   * 262_144 (256 KiB); 0: no limit.
   */
  maxPropertyBytes?: number;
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

export function ifc(options: IfcOptions = {}): BuiltinPlugin<IfcOptions> {
  return {
    id: "ifc",
    match: MATCHERS.ifc,
    capabilities: ["layers", "storeys", "ground", "selection", "pictures", "viewport"],
    options,
    load: () => import("./renderer.js").then((m) => m.renderer),
    prefetch: () => import("./renderer.js").then((m) => m.prefetch()),
  };
}
