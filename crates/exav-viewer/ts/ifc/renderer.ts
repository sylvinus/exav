import type { BufferGeometry, Mesh, Object3D } from "three";

import { fetchNeeds } from "../core/prefetch.js";
import { writable } from "../core/store.js";
import type { GroundController, LayersController, Renderer, Selection } from "../core/types.js";
import { createModelEngine, DEFAULT_MAX_PROPERTY_BYTES, DEFAULT_MAX_TRIANGLES, DEFAULT_TIMEOUT_MS, modelWarnings, type BatchMeta, type ModelRequest, type ParsedModel } from "../model/engine.js";
import { modelWorker } from "../model/model-worker.js";
import { createScene } from "../model/scene.js";
import { createStoreys, storeyShown } from "../model/storeys.js";
import { loadThree } from "../model/three.js";
import { batchLook, categoryColor } from "./colours.js";
import { followDetails } from "./details.js";
import type { IfcOptions } from "./index.js";

const GROUNDS = { light: "#ffffff", dark: "#212830" } as const;

/** What has to follow the ground or disappear into it: the outlines, and the grid. */
const INK = {
  light: { edges: "#334155", grid: "#cbd5e1" },
  dark: { edges: "#cbd5e1", grid: "#475569" },
} as const;

/** What the renderer takes: `IfcOptions` and `StepOptions` both fit. */
export type PartsOptions = IfcOptions & { maxParts?: number };

/**
 * A model made of named parts, each in a class that can be hidden: what
 * differs between IFC and STEP.
 */
export interface PartsKind {
  kind: "ifc" | "step";
  /** As the view is labelled. */
  label: string;
  /** What the engine is asked besides the bytes and the triangle limit. */
  request(options: PartsOptions): Partial<ModelRequest>;
  /** A batch's colour: the file's, or one chosen for its class. */
  look(color: BatchMeta["color"], name: string): { rgb: [number, number, number]; alpha: number };
  /** The layer list's swatch for a class, `#rrggbb`. */
  swatch(name: string, color: BatchMeta["color"]): string;
  /** Classes hidden until asked for. */
  hidden: ReadonlySet<string>;
  /** Whether a tapped element can be asked what the file says of it (IFC). */
  details: boolean;
  /** The smallest radius, in metres, the view is framed on. */
  smallest: number;
  /**
   * The bytes to read, in a buffer of their own, when they are not the
   * file's: a compressed file, inflated to at most `maxBytes` (0: no limit)
   * or `TooLarge`.
   */
  unpack?(file: Uint8Array, maxBytes: number): Promise<Uint8Array>;
}

/** A file that inflates past the limit. */
export class TooLarge extends Error {}

const IFC: PartsKind = {
  kind: "ifc",
  label: "IFC",
  request: () => ({}),
  look: batchLook,
  swatch: categoryColor,
  // Rooms are boxes around everything else.
  hidden: new Set(["IFCSPACE"]),
  details: true,
  smallest: 0.5,
};

/** STEP's too. */
export const prefetch = () => fetchNeeds({ workers: [modelWorker], chunks: [loadThree] });

export const partsRenderer = (parts: PartsKind): Renderer<PartsOptions> => ({
  async mount(host, ctx) {
    ctx.status({ phase: "loading" });
    const colors = { ...GROUNDS, ...ctx.options.colors };
    const engine = createModelEngine(modelWorker);
    let destroyed = false;
    const disposers: (() => void)[] = [() => engine.destroy()];
    const destroy = () => {
      if (destroyed) return;
      destroyed = true;
      for (const d of disposers.splice(0).reverse()) d();
    };
    // A session closed while the model is still being read: the worker is
    // stopped now, not when it would have finished.
    ctx.signal.addEventListener("abort", destroy, { once: true });

    try {
      const [[three, { OrbitControls }], source] = await Promise.all([loadThree(), ctx.source.bytes()]);
      if (destroyed || ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
      ctx.status({ phase: "loading", step: "read" });
      const bytes = parts.unpack ? await parts.unpack(source, ctx.detector.limits.maxExtractedBytes) : source.slice();
      if (destroyed || ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
      const timeout = ctx.options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
      const model = (await engine.call({ ...parts.request(ctx.options), kind: parts.kind, bytes: bytes.buffer as ArrayBuffer, maxTriangles: ctx.options.maxTriangles ?? DEFAULT_MAX_TRIANGLES }, [bytes.buffer as ArrayBuffer], timeout)) as ParsedModel;
      // The engine that read the file holds what the reading took, several
      // times the file's size: it is stopped now. Another keeps the file,
      // indexed, to say what it holds of each element tapped, and goes, with
      // that memory, when the model is closed.
      engine.destroy();
      const file = model.file;
      delete model.file;
      if (destroyed || ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
      const properties = parts.details ? createModelEngine(modelWorker) : null;
      if (properties) disposers.push(() => properties.destroy());
      // Not waited for: a question asked meanwhile waits behind it in the
      // worker. A file that cannot be opened leaves the elements' details
      // unavailable, and the model as it is.
      if (file) properties?.call({ kind: "ifc", open: true, bytes: file }, [file], timeout).catch(() => undefined);
      ctx.status({ phase: "loading", step: "render" });
      const { meta } = model;

      const root = document.createElement("div");
      root.className = `exav-viewer-${parts.kind}`;
      host.append(root);
      disposers.push(() => root.remove());

      // What the view is framed on, in model metres relative to its origin:
      // the elements, less any left far from the rest (the reader's `framing`).
      const b = meta.framing ?? meta.bounds ?? [0, 0, 0, 1, 1, 1];
      const box = new three.Box3(new three.Vector3(b[0], b[2], -b[4]), new three.Vector3(b[3], b[5], -b[1]));
      const sphere = box.getBoundingSphere(new three.Sphere());
      const radius = Math.max(sphere.radius, parts.smallest);
      // Framed from the front, above and to the right, at the distance the fit gives.
      const direction = new three.Vector3(1, 0.7, 1).normalize();

      const view = createScene({
        three,
        Controls: OrbitControls,
        root,
        file: { name: ctx.file.name, kind: parts.label },
        // As the other 3D models: bright colours kept as they are.
        renderer: { toneMapping: three.NeutralToneMapping, exposure: 1 },
        camera: { near: radius / 1000, far: radius * 100, position: sphere.center.clone().add(direction), target: sphere.center, fitRadius: radius },
        arrowKeys: ctx.options.arrowKeys,
        keyboard: ctx.options.keyboard,
        wheel: ctx.options.wheel,
      });
      disposers.push(view.destroy);
      const { gl, scene } = view;
      // IFC and STEP are Z-up, three.js Y-up.
      const world = new three.Group();
      world.rotation.x = -Math.PI / 2;
      scene.add(world);
      const geometries: BufferGeometry[] = [];
      const materials: { dispose(): void }[] = [];
      disposers.push(() => {
        for (const g of geometries) g.dispose();
        for (const m of materials) m.dispose();
      });

      // Lamps that keep the file's colours recognisable: a sky over a grey
      // ground, a key light from the front right, a weaker one behind, so
      // that each side of a box has its own shade. Intensities in three.js's
      // units (pi is the albedo itself).
      scene.add(new three.HemisphereLight(0xffffff, 0x8a8f99, 1.9));
      const key = new three.DirectionalLight(0xffffff, 1.3);
      key.position.set(0.6, 1, 0.8);
      scene.add(key);
      const fill = new three.DirectionalLight(0xffffff, 0.45);
      fill.position.set(-0.8, 0.4, -0.6);
      scene.add(fill);

      let ground: "light" | "dark" = ctx.options.ground ?? "light";
      const edgeMaterial = new three.LineBasicMaterial({ color: INK[ground].edges, transparent: true, opacity: 0.55 });
      materials.push(edgeMaterial);

      // One mesh (and one outline) per batch, grouped by class to hide.
      const byClass = new Map<string, Object3D[]>();
      // The storey of each batch's objects, and the storeys hidden.
      const storeyOf = new Map<Object3D, number | null>();
      let hiddenStoreys: ReadonlySet<number> = new Set();
      const meshes: Mesh[] = [];
      /** Per batch, its triangle -> element. */
      const owner: Int32Array[] = meta.batches.map((b) => new Int32Array(b.indices / 3).fill(-1));
      meta.elements.forEach((e, i) => {
        for (const [b, first, count] of e.ranges) owner[b]?.fill(i, first / 3, (first + count) / 3);
      });
      meta.batches.forEach((b, i) => {
        const geometry = new three.BufferGeometry();
        geometry.setAttribute("position", new three.BufferAttribute(model.positions.subarray(b.vertex * 3, (b.vertex + b.vertices) * 3), 3));
        geometry.setAttribute("normal", new three.BufferAttribute(model.normals.subarray(b.vertex * 3, (b.vertex + b.vertices) * 3), 3));
        geometry.setIndex(new three.BufferAttribute(model.indices.subarray(b.index, b.index + b.indices), 1));
        geometries.push(geometry);
        // The class's colour where the file gives none.
        const look = parts.look(b.color, b.class);
        const alpha = look.alpha;
        const color = new three.Color().setRGB(look.rgb[0], look.rgb[1], look.rgb[2], three.SRGBColorSpace);
        const material = new three.MeshLambertMaterial({
          color,
          // Files do not agree on which way a face points.
          side: three.DoubleSide,
          transparent: alpha < 1,
          opacity: alpha,
          depthWrite: alpha >= 1,
          // The outline is drawn over the faces it borders.
          polygonOffset: true,
          polygonOffsetFactor: 1,
          polygonOffsetUnits: 1,
        });
        materials.push(material);
        const mesh = new three.Mesh(geometry, material);
        mesh.userData.batch = i;
        // Glass after what is behind it.
        if (alpha < 1) mesh.renderOrder = 1;
        world.add(mesh);
        meshes.push(mesh);
        const objects = [mesh as Object3D];
        if (b.edges > 0) {
          const eg = new three.BufferGeometry();
          eg.setAttribute("position", new three.BufferAttribute(model.edges.subarray(b.edge * 3, (b.edge + b.edges) * 3), 3));
          geometries.push(eg);
          const lines = new three.LineSegments(eg, edgeMaterial);
          world.add(lines);
          objects.push(lines);
        }
        for (const o of objects) storeyOf.set(o, b.storey ?? null);
        const list = byClass.get(b.class) ?? [];
        list.push(...objects);
        byClass.set(b.class, list);
      });

      const names = [...byClass.keys()].sort((a, b) => a.localeCompare(b));
      const visible = new Map(names.map((n) => [n, !parts.hidden.has(n)]));
      const swatches = new Map<string, string>();
      for (const b of meta.batches) if (!swatches.has(b.class)) swatches.set(b.class, parts.swatch(b.class, b.color));
      const applyVisibility = () => {
        for (const [n, objects] of byClass) for (const o of objects) o.visible = (visible.get(n) ?? true) && storeyShown(storeyOf.get(o), hiddenStoreys);
      };
      applyVisibility();

      // A floor grid under the model: a metre per cell for a building, up to a
      // hundred cells; ten cells for a part, which may be millimetres across.
      const span = Math.max(box.max.x - box.min.x, box.max.z - box.min.z, 2 * parts.smallest) * 1.5;
      const cells = parts.kind === "ifc" ? Math.min(Math.max(Math.round(span), 10), 100) : 10;
      let grid = new three.GridHelper(span, cells, INK[ground].grid, INK[ground].grid);
      const placeGrid = () => {
        grid.position.set(sphere.center.x, box.min.y - radius * 0.001, sphere.center.z);
        scene.add(grid);
      };
      placeGrid();
      disposers.push(() => {
        grid.geometry.dispose();
        (grid.material as { dispose(): void }).dispose();
      });

      const raster = view.raster({
        // Z up in metres, the buffers relative to the engine's origin.
        frame: { zUp: true, origin: meta.origin, offset: [0, 0, 0] },
        sphere: { center: [sphere.center.x, sphere.center.y, sphere.center.z], radius },
        ground: () => ({ type: "solid", color: colors[ground] }),
        // The viewer's own: the floor grid and the selection's highlight.
        skip: (o) => o === grid || o === highlight,
        tile: ctx.options.rasterTile,
        supersample: ctx.options.rasterSupersample,
      });

      const paint = () => {
        scene.background = new three.Color(colors[ground]);
        edgeMaterial.color.set(INK[ground].edges);
        scene.remove(grid);
        grid.geometry.dispose();
        (grid.material as { dispose(): void }).dispose();
        grid = new three.GridHelper(span, cells, INK[ground].grid, INK[ground].grid);
        placeGrid();
        view.invalidate();
      };
      paint();
      view.start();

      // ── selection ──
      const selection = writable<Selection | null>(null);
      const highlightMaterial = new three.MeshBasicMaterial({
        color: ctx.options.highlight ?? "#0284c7",
        side: three.DoubleSide,
        polygonOffset: true,
        polygonOffsetFactor: -1,
        polygonOffsetUnits: -1,
      });
      materials.push(highlightMaterial);
      let highlight: Mesh | null = null;
      const clearHighlight = () => {
        if (!highlight) return;
        world.remove(highlight);
        highlight.geometry.dispose();
        highlight = null;
      };
      disposers.push(clearHighlight);
      let selected: number | null = null;
      const select = (index: number | null) => {
        selected = index;
        clearHighlight();
        if (index === null) {
          selection.set(null);
          view.invalidate();
          return;
        }
        const e = meta.elements[index]!;
        let n = 0;
        for (const [, , count] of e.ranges) n += count;
        const positions = new Float32Array(n * 3);
        let at = 0;
        for (const [bi, first, count] of e.ranges) {
          const batch = meta.batches[bi]!;
          for (let k = first; k < first + count; k++) {
            const v = (batch.vertex + model.indices[batch.index + k]!) * 3;
            positions.set(model.positions.subarray(v, v + 3), at);
            at += 3;
          }
        }
        const g = new three.BufferGeometry();
        g.setAttribute("position", new three.BufferAttribute(positions, 3));
        highlight = new three.Mesh(g, highlightMaterial);
        world.add(highlight);
        // A STEP part's assembly is already in its category, the path to it.
        const storey = parts.kind === "ifc" && e.node !== null ? meta.nodes[e.node]?.name : undefined;
        const base: Selection = { name: e.name, category: e.class, ...(storey ? { storey } : {}), ...(e.globalId ? { globalId: e.globalId } : {}) };
        selection.set(properties ? { ...base, details: "waiting" } : base);
        view.invalidate();
        if (!properties) return;
        // What the file says of it comes from the engine that opened the file.
        void followDetails({
          engine: properties,
          id: e.id,
          maxBytes: ctx.options.maxPropertyBytes ?? DEFAULT_MAX_PROPERTY_BYTES,
          timeoutMs: timeout,
          current: () => !destroyed && !ctx.signal.aborted && selected === index,
          show: (details) => selection.set({ ...base, details }),
        });
      };
      const raycaster = new three.Raycaster();
      const pointer = new three.Vector2();
      let down: { x: number; y: number } | null = null;
      const onDown = (ev: PointerEvent) => (down = { x: ev.clientX, y: ev.clientY });
      const onUp = (ev: PointerEvent) => {
        // A drag turns the view; a tap picks.
        if (!down || Math.hypot(ev.clientX - down.x, ev.clientY - down.y) > 4) return;
        down = null;
        const r = gl.domElement.getBoundingClientRect();
        pointer.set(((ev.clientX - r.left) / r.width) * 2 - 1, -((ev.clientY - r.top) / r.height) * 2 + 1);
        raycaster.setFromCamera(pointer, view.camera);
        const hit = raycaster.intersectObjects(
          meshes.filter((m) => m.visible),
          false,
        )[0];
        const element = hit?.faceIndex != null ? owner[hit.object.userData.batch as number]?.[hit.faceIndex] : undefined;
        select(element !== undefined && element >= 0 ? element : null);
      };
      gl.domElement.addEventListener("pointerdown", onDown);
      gl.domElement.addEventListener("pointerup", onUp);

      const items = () => names.map((n) => ({ id: n, name: n, color: swatches.get(n)!, visible: visible.get(n) ?? true }));
      const layersStore = writable({ kind: "categories" as const, items: items() });
      const publish = () => layersStore.set({ kind: "categories", items: items() });
      const setVisible = (ids: readonly string[], v: boolean) => {
        for (const id of ids) if (visible.has(id)) visible.set(id, v);
        applyVisibility();
        publish();
        view.invalidate();
      };
      const layers: LayersController = {
        ...layersStore,
        setVisible: (id, v) => setVisible([id], v),
        setAll: (v) => setVisible(names, v),
      };
      // Storeys: whole batches are hidden; a tapped element in a storey that goes is let go.
      const storeys = createStoreys(meta, (hidden) => {
        hiddenStoreys = hidden;
        applyVisibility();
        const storey = selected === null ? null : (meta.elements[selected]?.storey ?? null);
        if (storey !== null && hidden.has(storey)) select(null);
        view.invalidate();
      });
      const groundStore = writable(ground);
      const groundController: GroundController = {
        ...groundStore,
        colors,
        set(next) {
          ground = next;
          groundStore.set(next);
          paint();
        },
      };
      const warnings = writable(modelWarnings(meta, parts.kind));
      ctx.status(meta.elements.length > 0 ? { phase: "ready" } : { phase: "empty" });
      return {
        controllers: { layers, ...(storeys ? { storeys } : {}), ground: groundController, selection, warnings, pictures: raster.pictures, viewport: raster.viewport },
        resize: view.resize,
        destroy,
      };
    } catch (error) {
      // The worker and the context go now.
      destroy();
      if (error instanceof TooLarge && !ctx.signal.aborted) {
        ctx.status({ phase: "error", error: { code: "too_large", cause: error } });
        return { controllers: {}, resize: () => {}, destroy: () => {} };
      }
      throw error;
    }
  },
});

export const renderer: Renderer<IfcOptions> = partsRenderer(IFC);
