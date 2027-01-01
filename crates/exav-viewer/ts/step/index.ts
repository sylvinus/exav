/**
 * `@exav/viewer/step`: STEP parts and assemblies (AP203, AP214, AP242; .stp,
 * .step and the gzipped .stpz) read and meshed by exav's own engine
 * (exav-render, Rust compiled to WebAssembly) in a worker, drawn with
 * three.js (a peer dependency). Solids and surface models, placed as the
 * assembly places them, in the file's colours. The parts can be hidden, by
 * their path of names in the assembly, and a tapped part says which it is.
 * Dimensions, tolerances and notes, wireframes and tessellated shapes are
 * not drawn, and the `warnings` controller says so.
 *
 * Pictures and the viewport are as in `@exav/viewer/ifc`, in metres, Z up.
 */
import { MATCHERS } from "../core/formats.js";
import type { ArrowKeys } from "../core/keys.js";
import type { CanvasWheel } from "../core/wheel.js";
import type { BuiltinPlugin } from "../core/types.js";

export interface StepOptions {
  /** The arrows a focused model takes to turn its view, as `IfcOptions.arrowKeys`. */
  arrowKeys?: ArrowKeys;
  /** Whether a focused model takes keys at all. Default true. */
  keyboard?: boolean;
  /** What a plain wheel or two-finger scroll does, as `IfcOptions.wheel`. */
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
   * Most triangles the model may produce. Past it the remaining parts are
   * left out and the `model_truncated` warning shown. Default 6_000_000.
   */
  maxTriangles?: number;
  /**
   * Most occurrences of parts and assemblies placed. An assembly may place
   * the same one many times over, so a small file can name millions. Past it
   * they are left out and the `model_truncated` warning shown. Default
   * 100_000; 0: no limit.
   */
  maxParts?: number;
  /** Testing and tuning, as `IfcOptions.rasterTile`. */
  rasterTile?: number;
  /** Testing and tuning, as `IfcOptions.rasterSupersample`. */
  rasterSupersample?: number;
}

export function step(options: StepOptions = {}): BuiltinPlugin<StepOptions> {
  return {
    id: "step",
    match: MATCHERS.step,
    capabilities: ["layers", "ground", "selection", "pictures", "viewport"],
    options,
    load: () => import("./renderer.js").then((m) => m.renderer),
    prefetch: () => import("./renderer.js").then((m) => m.prefetch()),
  };
}
