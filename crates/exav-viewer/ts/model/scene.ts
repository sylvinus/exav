/**
 * What the 3D viewers (`./stl.ts`, `../ifc/renderer.ts`) have in common: the
 * renderer and its canvas, the camera, the orbit controls, the keyboard, the
 * size, the pictures, and a frame loop that draws when something changed.
 * What a viewer puts in the scene (materials, lights, ground, picking) stays
 * with the viewer.
 *
 * The camera's up axis stays +Y: both viewers turn the model, not the camera.
 */
import type * as THREE from "three";
import type { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";

import { leavesToPage, type ArrowKeys } from "../core/keys.js";
import { wheelDoes, wheelPixels, type CanvasWheel } from "../core/wheel.js";
import { fitDistance } from "./camera.js";
import { createModelRaster, type ModelRaster, type ModelRasterConfig } from "./raster.js";

type Three = typeof THREE;

/** The camera's vertical field of view (degrees). */
export const FOV = 45;

/** An arrow key turns the view by this much (radians). */
const KEY_ANGLE = Math.PI / 36;
/** `+` and `-` multiply the distance to the target by this. */
const KEY_ZOOM = 1.1;
/** Shift and an arrow move the view by this share of the distance to the target. */
const KEY_PAN = 0.05;

/** The arrow keys, as (right, up). */
const ARROWS = new Map<string, readonly [number, number]>([
  ["ArrowLeft", [-1, 0]],
  ["ArrowRight", [1, 0]],
  ["ArrowUp", [0, 1]],
  ["ArrowDown", [0, -1]],
]);

export interface SceneConfig {
  three: Three;
  /** The class from `three/examples/jsm/controls/OrbitControls.js`, loaded with three. */
  Controls: typeof OrbitControls;
  /** The element the canvas goes in; its size is the canvas's. */
  root: HTMLElement;
  /** The file's name, and what it is ("STL"): the canvas's accessible name. */
  file: { name: string; kind: string };
  renderer: {
    /** A transparent canvas, over the page's own ground. Default false. */
    alpha?: boolean;
    /** Shadow maps (`PCFShadowMap`). Default false. */
    shadows?: boolean;
    toneMapping?: THREE.ToneMapping;
    exposure?: number;
  };
  /**
   * Where the camera starts: what `0` goes back to. With `fitRadius`, only the
   * direction of `position` from `target` counts: the camera is put on that
   * line at the distance that holds a sphere of that radius around `target`
   * whole (`fitDistance`), and again whenever the root's shape changes, until
   * the camera is moved.
   */
  camera: { near: number; far: number; position: THREE.Vector3; target: THREE.Vector3; fitRadius?: number };
  /** Keeps the camera above a floor. */
  maxPolarAngle?: number;
  /** The arrows the canvas takes. Default "all". */
  arrowKeys?: ArrowKeys;
  /** False: the canvas takes no key and is no tab stop. Default true. */
  keyboard?: boolean;
  /** What a plain wheel does. Default "zoom". */
  wheel?: CanvasWheel;
}

export interface SceneView {
  gl: THREE.WebGLRenderer;
  scene: THREE.Scene;
  camera: THREE.PerspectiveCamera;
  controls: OrbitControls;
  /** Something the canvas shows changed (a material, a light, visibility, a texture): draw on the next frame. */
  invalidate(): void;
  /** The root's size changed. Also called by the observer `start` sets. */
  resize(): void;
  /** The pictures and the viewport of this scene; its `sync` runs every frame. */
  raster(config: Omit<ModelRasterConfig, "three" | "scene" | "camera" | "controls" | "renderer" | "home">): ModelRaster;
  /** Sizes the canvas and starts the frame loop. */
  start(): void;
  destroy(): void;
}

export function createScene(config: SceneConfig): SceneView {
  const { three, root } = config;

  const gl = new three.WebGLRenderer({ antialias: true, alpha: config.renderer.alpha ?? false });
  gl.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  if (config.renderer.alpha) gl.setClearAlpha(0);
  if (config.renderer.shadows) {
    gl.shadowMap.enabled = true;
    // PCFSoftShadowMap is gone since r186.
    gl.shadowMap.type = three.PCFShadowMap;
  }
  if (config.renderer.toneMapping !== undefined) gl.toneMapping = config.renderer.toneMapping;
  if (config.renderer.exposure !== undefined) gl.toneMappingExposure = config.renderer.exposure;
  const canvas = gl.domElement;
  canvas.className = "exav-viewer-model-canvas";
  root.append(canvas);

  const scene = new three.Scene();
  const shape = () => (root.clientWidth && root.clientHeight ? root.clientWidth / root.clientHeight : 1);
  const camera = new three.PerspectiveCamera(FOV, shape(), config.camera.near, config.camera.far);
  camera.position.copy(config.camera.position);
  const controls = new config.Controls(camera, canvas);
  controls.target.copy(config.camera.target);
  // Towards what is under the pointer, not the middle of the model.
  controls.zoomToCursor = true;
  if (config.maxPolarAngle !== undefined) controls.maxPolarAngle = config.maxPolarAngle;
  controls.update();
  controls.saveState();

  // ── framing ──
  const { fitRadius } = config.camera;
  const aim = config.camera.target.clone();
  const heading = config.camera.position.clone().sub(aim).normalize();
  /** Where a camera of this shape holds the whole model (only with `fitRadius`). */
  const homeView = (aspect: number) => ({ position: aim.clone().addScaledVector(heading, fitDistance(fitRadius ?? 0, FOV, aspect)), target: aim.clone() });
  /** The view `goHome` gave the camera last; the camera is at home while it is still in it. */
  let home: ReturnType<typeof homeView> | null = null;
  const atHome = () => !!home && camera.position.distanceTo(home.position) + controls.target.distanceTo(home.target) <= 1e-6 * home.position.distanceTo(home.target);
  const goHome = () => {
    if (fitRadius === undefined) return;
    home = homeView(camera.aspect);
    camera.position.copy(home.position);
    controls.target.copy(home.target);
    // Far enough for a view that is very narrow.
    camera.far = Math.max(config.camera.far, home.position.distanceTo(home.target) + 2 * fitRadius);
    camera.updateProjectionMatrix();
    controls.update();
    controls.saveState();
  };
  goHome();

  // Inertia is motion the user did not ask for.
  const motion = typeof matchMedia === "function" ? matchMedia("(prefers-reduced-motion: reduce)") : null;
  const damping = () => (controls.enableDamping = !motion?.matches);
  damping();
  motion?.addEventListener("change", damping);

  let dirty = true;
  const invalidate = () => (dirty = true);
  controls.addEventListener("change", invalidate);
  // A restored context starts empty.
  canvas.addEventListener("webglcontextrestored", invalidate);

  // ── keyboard ──
  const keyboard = config.keyboard !== false;
  // A canvas that takes no key is no tab stop.
  if (keyboard) canvas.tabIndex = 0;
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", `${config.file.name} (${config.file.kind})`);
  const offset = new three.Vector3();
  const spherical = new three.Spherical();
  const shift = new three.Vector3();
  const orbit = (theta: number, phi: number) => {
    offset.copy(camera.position).sub(controls.target);
    spherical.setFromVector3(offset);
    spherical.theta += theta;
    spherical.phi = Math.min(controls.maxPolarAngle, Math.max(controls.minPolarAngle, spherical.phi + phi));
    spherical.makeSafe();
    camera.position.copy(controls.target).add(offset.setFromSpherical(spherical));
  };
  const dolly = (factor: number) => {
    offset.copy(camera.position).sub(controls.target);
    const length = Math.min(controls.maxDistance, Math.max(controls.minDistance, offset.length() * factor));
    camera.position.copy(controls.target).add(offset.setLength(length));
  };
  const pan = (right: number, up: number) => {
    const step = camera.position.distanceTo(controls.target) * KEY_PAN;
    camera.updateMatrixWorld();
    shift.setFromMatrixColumn(camera.matrixWorld, 0).multiplyScalar(right * step);
    shift.addScaledVector(offset.setFromMatrixColumn(camera.matrixWorld, 1), up * step);
    camera.position.add(shift);
    controls.target.add(shift);
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.ctrlKey || e.altKey || e.metaKey || leavesToPage(config.arrowKeys, e)) return;
    // An arrow turns the view as a drag in that direction would; with Shift it moves it that way.
    const arrow = ARROWS.get(e.key);
    if (arrow) {
      if (e.shiftKey) pan(arrow[0], arrow[1]);
      else orbit(-arrow[0] * KEY_ANGLE, arrow[1] * KEY_ANGLE);
    } else if (e.key === "+" || e.key === "=") dolly(1 / KEY_ZOOM);
    else if (e.key === "-" || e.key === "_") dolly(KEY_ZOOM);
    else if (e.key === "0") {
      controls.reset();
      goHome();
    }
    else return;
    // The page, a dialog or a frame's host do not take the key as well.
    e.preventDefault();
    controls.update();
    invalidate();
  };
  if (keyboard) canvas.addEventListener("keydown", onKey);

  // ── wheel ──
  // The controls zoom on every wheel. Other than "zoom", a plain wheel moves the
  // view or is left to the page: the controls' zoom is off while they see it
  // (the event goes on to the page's own listeners). Ctrl and ⌘ (a trackpad
  // pinch) go to the controls.
  const wheelOff = (e: WheelEvent) => {
    const does = wheelDoes(config.wheel, e);
    if (does === "zoom" || e.target !== canvas) return;
    controls.enableZoom = false;
    if (does === "page") return;
    e.preventDefault();
    // The view moves as the page would scroll, by the pixels the target spans at its distance.
    const { dx, dy } = wheelPixels(e, root.clientHeight);
    const perPixel = (2 * camera.position.distanceTo(controls.target) * Math.tan((camera.fov * Math.PI) / 360)) / Math.max(1, root.clientHeight);
    camera.updateMatrixWorld();
    shift.setFromMatrixColumn(camera.matrixWorld, 0).multiplyScalar(dx * perPixel);
    shift.addScaledVector(offset.setFromMatrixColumn(camera.matrixWorld, 1), -dy * perPixel);
    camera.position.add(shift);
    controls.target.add(shift);
    controls.update();
    invalidate();
  };
  const wheelOn = () => (controls.enableZoom = true);
  if (config.wheel === "pan" || config.wheel === "page") {
    // The root's capture listener runs before the controls' on the canvas, the canvas's own after them.
    root.addEventListener("wheel", wheelOff, { capture: true, passive: false });
    canvas.addEventListener("wheel", wheelOn);
  }

  // ── size ──
  const resize = () => {
    const { clientWidth, clientHeight } = root;
    if (!clientWidth || !clientHeight) return;
    const following = atHome();
    gl.setSize(clientWidth, clientHeight, false);
    camera.aspect = clientWidth / clientHeight;
    camera.updateProjectionMatrix();
    if (following) goHome();
    invalidate();
  };
  const observer = new ResizeObserver(resize);

  // ── pictures, and the loop ──
  let raster: ModelRaster | null = null;
  let frame = 0;
  const tick = () => {
    frame = requestAnimationFrame(tick);
    controls.update();
    raster?.sync();
    if (!dirty) return;
    dirty = false;
    gl.render(scene, camera);
  };

  let destroyed = false;
  return {
    gl,
    scene,
    camera,
    controls,
    invalidate,
    resize,
    raster(rest) {
      const homeAt =
        fitRadius === undefined
          ? undefined
          : () => {
              const { position, target } = homeView(1);
              return { position: position.toArray(), target: target.toArray() };
            };
      raster = createModelRaster({ ...rest, three, scene, camera, controls, renderer: gl, home: homeAt });
      return raster;
    },
    start() {
      resize();
      observer.observe(root);
      tick();
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      cancelAnimationFrame(frame);
      observer.disconnect();
      raster?.destroy();
      motion?.removeEventListener("change", damping);
      canvas.removeEventListener("keydown", onKey);
      root.removeEventListener("wheel", wheelOff, { capture: true });
      canvas.removeEventListener("wheel", wheelOn);
      canvas.removeEventListener("webglcontextrestored", invalidate);
      controls.dispose();
      gl.dispose();
      // Give the context back now: a browser holds about sixteen.
      gl.forceContextLoss();
      canvas.remove();
    },
  };
}
