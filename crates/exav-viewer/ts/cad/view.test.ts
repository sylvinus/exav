import { beforeEach, expect, it, vi } from "vitest";

import type { GroundController, LayoutsController, RenderContext, Status, ZoomController } from "../core/types.js";
import type { CadRequest } from "./cad.worker.js";
import type { CadOptions } from "./plugin.js";
import type { ParsedDrawing } from "./types.js";

type LayoutRequest = { layout: string; answer(): void; fail(error: Error): void };
const engine = vi.hoisted(() => ({ layouts: [] as LayoutRequest[] }));

const drawing = (layout: string): ParsedDrawing => ({
  strokes: new ArrayBuffer(32),
  fills: new ArrayBuffer(0),
  texts: new ArrayBuffer(0),
  textStrings: new ArrayBuffer(0),
  clips: new ArrayBuffer(0),
  strokeTiles: new ArrayBuffer(0),
  fillTiles: new ArrayBuffer(0),
  translucentRuns: new ArrayBuffer(0),
  layers: [],
  layouts: [
    { name: "Model", isModel: true },
    { name: "A1", isModel: false },
  ],
  layout,
  origin: [0, 0],
  extents: [0, 0, 1, 1],
  warnings: {
    unknownEntities: 0,
    missingBlocks: 0,
    textRuns: 0,
    strokeGlyphs: 0,
    hatchPatternsMissing: 0,
    hatchPatternsTruncated: 0,
    externalReferences: 0,
    depthExceeded: 0,
    sceneTruncated: 0,
    proxyWithoutGraphics: 0,
    notDrawn: {},
    externalFiles: [],
    outsideView: 0,
    outsideReach: 0,
  },
  sheet: { mmPerUnit: 0, lineweights: false, paper: null },
  maxOrder: 0,
  opaqueStrokes: 1,
  opaqueFills: 0,
  opaqueStrokeTiles: 0,
  opaqueFillTiles: 0,
  parseMs: 0,
});

// The worker: a layout is answered when the test says so.
vi.mock("../core/worker-host.js", () => ({
  createWorkerHost: () => ({
    call: (r: CadRequest) => {
      if (r.kind === "load") return Promise.resolve({ preview: null, unsupported: null });
      if (r.kind === "parse") return Promise.resolve(drawing(""));
      return new Promise((resolve, reject) => {
        const { layout } = r as { layout: string };
        engine.layouts.push({ layout, answer: () => resolve(drawing(layout)), fail: reject });
      });
    },
    destroy() {},
  }),
}));

// No WebGL here: the renderer keeps a camera and draws nothing.
vi.mock("./renderer/renderer.js", async () => {
  const { Camera } = await import("./renderer/camera.js");
  return {
    Renderer: class {
      camera = new Camera();
      drawn = new Camera();
      background = [1, 1, 1];
      setDrawing() {}
      setLayerVisibility() {}
      requestDraw() {}
      resize() {
        return false;
      }
      dispose() {}
    },
  };
});

const { renderer } = await import("./view.js");

const settle = () => new Promise((r) => setTimeout(r, 0));

async function open() {
  const statuses: Status[] = [];
  const ctx = {
    file: { id: "1", name: "plan.dwg", source: null },
    options: {},
    source: { bytes: async () => new Uint8Array(4) },
    signal: new AbortController().signal,
    status: (s: Status) => statuses.push(s),
  } as unknown as RenderContext<CadOptions>;
  const host = document.createElement("div");
  const { controllers } = await renderer.mount(host, ctx);
  return {
    statuses,
    canvas: host.querySelector("canvas")!,
    layouts: controllers.layouts as LayoutsController,
    ground: controllers.ground as GroundController,
    zoom: controllers.zoom as ZoomController,
  };
}

beforeEach(() => {
  engine.layouts = [];
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      disconnect() {}
    },
  );
  // jsdom has no canvas: a colour is what was written.
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(((kind: string) => (kind === "2d" ? { fillStyle: "" } : null)) as never);
});

it("does not jump when one of three fingers is lifted, and pinches with the two left", async () => {
  const { canvas, zoom } = await open();
  const finger = (type: string, pointerId: number, clientX: number, clientY: number) =>
    canvas.dispatchEvent(Object.assign(new MouseEvent(type, { clientX, clientY }), { pointerId }));
  const frames = () => new Promise((r) => setTimeout(r, 60));
  finger("pointerdown", 1, 0, 0);
  finger("pointerdown", 2, 100, 0);
  finger("pointerdown", 3, 100, 10);
  finger("pointerup", 1, 0, 0);
  const before = zoom.get().scale;
  finger("pointermove", 3, 100, 10);
  await frames();
  expect(zoom.get().scale).toBeCloseTo(before);
  finger("pointermove", 3, 100, 20);
  await frames();
  expect(zoom.get().scale).toBeCloseTo(before * 2);
});

it("goes back to the layout shown when it is chosen again while another is being drawn", async () => {
  const { layouts, statuses } = await open();
  void layouts.select("A1");
  void layouts.select("");
  for (const r of engine.layouts) r.answer();
  await settle();
  expect(layouts.get().current).toBe("");
  expect(statuses.at(-1)).toEqual({ phase: "ready" });
});

it("shows the layout chosen when the ground is changed while it is being drawn", async () => {
  const { layouts, ground } = await open();
  void layouts.select("A1");
  ground.set("dark");
  expect(engine.layouts).toHaveLength(2);
  for (const r of engine.layouts) r.answer();
  await settle();
  expect(layouts.get().current).toBe("A1");
});

it("does not put the failure of a layout no longer wanted over the one shown", async () => {
  const { layouts, statuses } = await open();
  void layouts.select("A1");
  void layouts.select("");
  engine.layouts[1]!.answer();
  await settle();
  engine.layouts[0]!.fail(new Error("no answer"));
  await settle();
  expect(statuses.at(-1)).toEqual({ phase: "ready" });
  // The one wanted says its failure, and can be asked for again.
  void layouts.select("A1");
  engine.layouts[2]!.fail(new Error("no answer"));
  await settle();
  expect(statuses.at(-1)).toMatchObject({ phase: "error" });
  void layouts.select("A1");
  expect(engine.layouts).toHaveLength(4);
});
