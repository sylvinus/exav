import type * as THREE from "three";

import { fetchNeeds } from "../core/prefetch.js";
import { writable } from "../core/store.js";
import type { Renderer } from "../core/types.js";
import {
  createModelEngine,
  DEFAULT_MAX_POINTS,
  DEFAULT_MAX_TEXTURE_BYTES,
  DEFAULT_MAX_TEXTURE_SIZE,
  DEFAULT_MAX_TEXTURES,
  DEFAULT_MAX_TRIANGLES,
  DEFAULT_TIMEOUT_MS,
  modelRequest,
  modelWarnings,
  type ModelKind,
  type ParsedModel,
} from "./engine.js";
import { DEFAULT_MAX_BUFFER_BYTES, readBuffers } from "./buffers.js";
import { parseGround } from "./camera.js";
import { followFigures } from "./figures.js";
import { modelInfo } from "./info.js";
import type { ModelOptions } from "./index.js";
import { batchMaterial, createTextures, decodeImages } from "./materials.js";
import { cloudMesh, pointSize } from "./points.js";
import { createScene } from "./scene.js";
import { loadThree } from "./three.js";

/**
 * A blue grey rather than white: the ground behind is pale, and a white part
 * on it is a silhouette with no faces.
 */
const SURFACE = 0xbfc9d7;

/** The kinds drawn here: IFC and STEP have parts to list, and a renderer of their own. */
type MeshKind = Exclude<ModelKind, "ifc" | "step">;

/** STL and 3MF (its specification) are Z up. OBJ and PLY say nothing, and what three.js and Blender write is Y up; glTF is Y up. */
const Z_UP: Record<MeshKind, boolean> = { stl: true, obj: false, ply: false, gltf: false, "3mf": true };

const KIND_NAMES: Record<MeshKind, string> = { stl: "STL", obj: "OBJ", ply: "PLY", gltf: "glTF", "3mf": "3MF" };

const loadRoom = () => import("three/examples/jsm/environments/RoomEnvironment.js");

/** What a model whose meshes `worker` makes fetches. */
export const prefetchWith = (worker: () => Worker) => fetchNeeds({ workers: [worker], chunks: [loadThree, loadRoom] });

/** The renderer of `kind`, its meshes made in the worker `worker` starts (`modelWorker`, or `threemfWorker` for a 3MF). */
export const rendererFor = (kind: MeshKind, worker: () => Worker): Renderer<ModelOptions> => ({
  async mount(host, ctx) {
    ctx.status({ phase: "loading" });
    const engine = createModelEngine(worker);
    const disposers: (() => void)[] = [() => engine.destroy()];
    let disposed = false;
    const dispose = () => {
      disposed = true;
      for (const d of disposers.splice(0).reverse()) d();
    };
    // Closing the file while it is read stops the worker now.
    ctx.signal.addEventListener("abort", dispose, { once: true });

    try {
      const [[three, { OrbitControls }], { RoomEnvironment }, source] = await Promise.all([loadThree(), loadRoom(), ctx.source.bytes()]);
      if (disposed || ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
      ctx.status({ phase: "loading", step: "read" });
      const bytes = source.slice();
      const maxTriangles = ctx.options.maxTriangles ?? DEFAULT_MAX_TRIANGLES;
      const timeout = ctx.options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
      // A glTF whose buffers and images are other files finds them among the
      // files around it, when it has any. So does an OBJ: its material
      // libraries first, then the images those name.
      let files: { name: string; bytes: ArrayBuffer }[] | undefined;
      const maxBufferBytes = ctx.options.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES;
      const { tree } = ctx.file;
      if (kind === "gltf" && tree) {
        const listed = (await engine.call({ kind, bytes: bytes.slice().buffer as ArrayBuffer, maxTriangles, list: true }, [], timeout)) as { files: string[] };
        files = await readBuffers(tree, listed.files, ctx.signal, maxBufferBytes);
      }
      // (An OBJ alone in its tree has nothing to look for: it is not sent for the names.)
      if (kind === "obj" && tree && tree.paths.some((p) => p !== tree.path)) {
        // Cloned, not transferred: the model's request needs the bytes again.
        const named = (await engine.call({ kind, bytes: bytes.buffer as ArrayBuffer, maxTriangles, list: true }, [], timeout)) as { files: string[] };
        const libraries = await readBuffers(tree, named.files, ctx.signal, maxBufferBytes, false);
        if (libraries.length) {
          const wanted = (await engine.call({ kind, bytes: new ArrayBuffer(0), maxTriangles, list: true, files: libraries }, [], timeout)) as { files: string[] };
          const left = maxBufferBytes - libraries.reduce((n, f) => n + f.bytes.byteLength, 0);
          // 0 is no limit: what is left of a limit that is spent is not 0.
          files = [...libraries, ...(await readBuffers(tree, wanted.files, ctx.signal, maxBufferBytes === 0 ? 0 : left > 0 ? left : -1, false))];
        }
      }
      const model = (await engine.call(
        modelRequest({
          kind,
          bytes: bytes.buffer as ArrayBuffer,
          maxTriangles,
          files,
          maxBufferBytes,
          maxExtractedBytes: ctx.detector.limits.maxExtractedBytes,
          maxPoints: ctx.options.maxPoints ?? DEFAULT_MAX_POINTS,
          maxTextureBytes: ctx.options.maxTextureBytes ?? DEFAULT_MAX_TEXTURE_BYTES,
          maxTextureSize: ctx.options.maxTextureSize ?? DEFAULT_MAX_TEXTURE_SIZE,
          maxTextures: ctx.options.maxTextures ?? DEFAULT_MAX_TEXTURES,
        }),
        [bytes.buffer as ArrayBuffer, ...(files ?? []).map((f) => f.bytes)],
        timeout,
      )) as ParsedModel;
      if (disposed || ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
      // The browser decodes the images the engine let through, at the sizes it said.
      const images = model.meta.images ?? [];
      const decoded = images.length ? await decodeImages(images, model.images, ctx.signal) : { bitmaps: [], failed: 0 };
      const textures = createTextures(three, decoded.bitmaps);
      disposers.push(textures.dispose);
      if (disposed || ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
      // The figures of the part are the engine's next work, while the model
      // is built and drawn here: they come into `info` when they are made, and
      // the engine goes then. Nothing here waits for them.
      const count = model.indices.length / 3;
      // A point cloud has no triangle to measure.
      const cloud = model.points.length > 0;
      const info = writable(modelInfo(model.meta, count, count > 0 ? "waiting" : undefined, model.points.length / 3));
      if (count > 0) void followFigures({ engine, kind, meta: model.meta, triangles: count, info, timeoutMs: timeout, stopped: () => disposed || ctx.signal.aborted, done: () => engine.destroy() });
      else engine.destroy();
      ctx.status({ phase: "loading", step: "render" });

      const root = document.createElement("div");
      root.className = "exav-viewer-model";
      host.append(root);
      disposers.push(() => root.remove());

      // The colours of the file's vertices or facets (STL: VisCAM, SolidView,
      // Magics) or points, as sRGB bytes.
      const colours = (bytes: Uint8Array) => {
        const rgb = new Float32Array(bytes.length);
        const c = new three.Color();
        for (let i = 0; i < rgb.length; i += 3) {
          c.setRGB(bytes[i]! / 255, bytes[i + 1]! / 255, bytes[i + 2]! / 255, three.SRGBColorSpace);
          rgb[i] = c.r;
          rgb[i + 1] = c.g;
          rgb[i + 2] = c.b;
        }
        return new three.BufferAttribute(rgb, 3);
      };
      // One geometry for each batch (a cloud is one): views of the engine's
      // buffers, so nothing is copied. The engine's normals: the file's where
      // it gives usable ones, else the facet's own from the corners (some
      // exporters write zeros in the file, which would light a mesh black).
      const geometries: THREE.BufferGeometry[] = [];
      const coloured: boolean[] = [];
      if (cloud) {
        const geometry = new three.BufferGeometry();
        geometry.setAttribute("position", new three.BufferAttribute(model.points, 3));
        coloured.push(model.pointColors.length > 0);
        if (coloured[0]) geometry.setAttribute("color", colours(model.pointColors));
        geometries.push(geometry);
      } else {
        for (const b of model.meta.batches) {
          const geometry = new three.BufferGeometry();
          const { vertex, vertices } = b;
          geometry.setAttribute("position", new three.BufferAttribute(model.positions.subarray(vertex * 3, (vertex + vertices) * 3), 3));
          geometry.setAttribute("normal", new three.BufferAttribute(model.normals.subarray(vertex * 3, (vertex + vertices) * 3), 3));
          // A batch's indices are into its own vertices.
          geometry.setIndex(new three.BufferAttribute(model.indices.subarray(b.index, b.index + b.indices), 1));
          coloured.push(b.color0 >= 0);
          if (b.color0 >= 0) geometry.setAttribute("color", colours(model.colors.subarray(b.color0, b.color0 + vertices * 3)));
          b.uv?.forEach((at, set) => {
            if (at >= 0) geometry.setAttribute(set === 0 ? "uv" : `uv${set}`, new three.BufferAttribute(model.uvs[set]!.subarray(at * 2, (at + vertices) * 2), 2));
          });
          geometries.push(geometry);
        }
      }
      disposers.push(() => geometries.forEach((g) => g.dispose()));
      // Every CAD application and printer means Z up; three.js means Y.
      const zUp = ctx.options.zUp ?? Z_UP[kind];
      const box = new three.Box3();
      for (const g of geometries) {
        if (zUp) g.rotateX(-Math.PI / 2);
        g.computeBoundingBox();
        if (g.boundingBox) box.union(g.boundingBox);
      }
      const size = box.getSize(new three.Vector3());
      const centre = box.getCenter(new three.Vector3());
      const span = Math.max(size.x, size.y, size.z) || 1;
      // The sphere around the part, which the camera is fitted to.
      const radius = size.length() / 2 || span / 2;

      const surface = ctx.options.surface ?? SURFACE;
      // A cloud is unlit squares, which cast no shadow.
      const materials: THREE.Material[] = [];
      disposers.push(() => materials.forEach((m) => m.dispose()));
      const drawn: THREE.Object3D[] = cloud
        ? [cloudMesh(three, geometries[0]!, { size: pointSize(model.points.length / 3, size), coloured: coloured[0]!, color: surface })]
        : geometries.map((g, i) => {
            const b = model.meta.batches[i]!;
            const material = batchMaterial(three, { material: b.material == null ? null : (model.meta.materials?.[b.material] ?? null), coloured: coloured[i]!, surface, textures });
            materials.push(material);
            const mesh = new three.Mesh(g, material);
            // A pane lets the light through.
            mesh.castShadow = !material.transparent;
            mesh.receiveShadow = true;
            return mesh;
          });
      if (cloud) {
        const mesh = drawn[0] as ReturnType<typeof cloudMesh>;
        materials.push(mesh.material);
        disposers.push(() => mesh.geometry.dispose());
      }
      // The group is the part: it stands on the middle of the floor, so the
      // orbit turns around the part.
      const part = new three.Group();
      part.add(...drawn);
      part.position.sub(centre);
      part.position.y += size.y / 2;

      const view = createScene({
        three,
        Controls: OrbitControls,
        root,
        file: { name: ctx.file.name, kind: KIND_NAMES[kind] },
        renderer: { alpha: true, shadows: true, toneMapping: three.NeutralToneMapping, exposure: 1 },
        camera: {
          near: span / 100,
          far: span * 100,
          // From the front, above and to the right, at the distance the fit gives.
          position: new three.Vector3(0.9, size.y / 2 + 0.8, 1.4),
          target: new three.Vector3(0, size.y / 2, 0),
          fitRadius: radius,
        },
        // Under the floor is only the back of the shadow catcher.
        maxPolarAngle: Math.PI / 2 - 0.02,
        arrowKeys: ctx.options.arrowKeys,
        keyboard: ctx.options.keyboard,
        wheel: ctx.options.wheel,
      });
      disposers.push(view.destroy);
      const { gl, scene } = view;
      scene.add(part);

      // An environment rather than lamps: a part is read by how its faces
      // catch the light. Rendered once into a cube map, nothing fetched.
      const pmrem = new three.PMREMGenerator(gl);
      const environment = pmrem.fromScene(new RoomEnvironment(), 0.04);
      disposers.push(() => {
        environment.texture.dispose();
        pmrem.dispose();
      });
      scene.environment = environment.texture;
      scene.environmentIntensity = 0.5;

      // One directional light, for the shadow that says where the part sits.
      const sun = new three.DirectionalLight(0xffffff, 1.2);
      sun.position.set(span * 0.8, span * 1.6, span);
      sun.castShadow = true;
      sun.shadow.mapSize.set(2048, 2048);
      const shadowSpan = span * 0.9;
      Object.assign(sun.shadow.camera, { left: -shadowSpan, right: shadowSpan, top: shadowSpan, bottom: -shadowSpan, near: span * 0.1, far: span * 8 });
      // Proportional to the model: a fixed bias is acne in millimetres and a
      // floating shadow in metres.
      sun.shadow.normalBias = span * 0.004;
      scene.add(sun);

      // Shades where the shadow falls and nothing else: the page's own
      // ground shows through the rest.
      const floor = new three.Mesh(new three.PlaneGeometry(span * 12, span * 12), new three.ShadowMaterial({ opacity: 0.22 }));
      disposers.push(() => {
        floor.geometry.dispose();
        floor.material.dispose();
      });
      floor.rotation.x = -Math.PI / 2;
      floor.receiveShadow = true;
      scene.add(floor);

      const raster = view.raster({
        frame: { zUp, origin: model.meta.origin, offset: [part.position.x, part.position.y, part.position.z] },
        sphere: { center: [0, size.y / 2, 0], radius },
        // The surface the canvas is drawn over (`--exav-viewer-model-bg`).
        ground: () => {
          const style = getComputedStyle(root);
          return parseGround(style.backgroundImage, style.backgroundColor);
        },
        // The lights of the picture's own renderer, as the viewer's.
        environment: (renderer) => {
          const pmrem = new three.PMREMGenerator(renderer);
          const room = new RoomEnvironment();
          const target = pmrem.fromScene(room, 0.04);
          return {
            texture: target.texture,
            dispose() {
              target.dispose();
              room.dispose();
              pmrem.dispose();
            },
          };
        },
        tile: ctx.options.rasterTile,
        supersample: ctx.options.rasterSupersample,
      });
      view.start();

      ctx.status(count > 0 || cloud ? { phase: "ready" } : { phase: "empty" });
      return {
        controllers: { info, warnings: writable(modelWarnings(model.meta, kind, decoded.failed)), pictures: raster.pictures, viewport: raster.viewport },
        resize: view.resize,
        destroy: dispose,
      };
    } catch (error) {
      // The worker and the context go now, not when the viewer closes.
      dispose();
      throw error;
    }
  },
});
