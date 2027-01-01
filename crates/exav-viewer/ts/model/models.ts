// What the STL, OBJ, PLY and glTF plugins load. A module of its own so that the
// frame's `model` engine has an entry that the 3MF's (`./threemf.ts`) does not
// share: the renderer behind both is one chunk, which each engine ships.
import type { ModelKind } from "./engine.js";
import { modelWorker } from "./model-worker.js";
import { prefetchWith, rendererFor as render } from "./stl.js";

export const prefetch = () => prefetchWith(modelWorker);
export const rendererFor = (kind: Exclude<ModelKind, "ifc" | "step" | "3mf">) => render(kind, modelWorker);
