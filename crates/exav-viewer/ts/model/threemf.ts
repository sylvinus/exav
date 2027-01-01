// What the 3MF plugin loads: the frame's `model3mf` engine starts here, and
// ships the worker and wasm module of 3MF, which no other model has.
import { threemfWorker } from "./threemf-worker.js";
import { prefetchWith, rendererFor as render } from "./stl.js";

export const prefetch = () => prefetchWith(threemfWorker);
export const rendererFor = (kind: "3mf") => render(kind, threemfWorker);
