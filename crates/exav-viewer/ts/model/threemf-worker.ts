// The worker that reads 3MF, with the wasm module of its own. Named apart from
// `model-worker.ts` so that only the 3MF's chunk, and so only the frame that
// opens a 3MF, holds it.
export const threemfWorker = (): Worker => new Worker(new URL("./threemf.worker.js", import.meta.url), { type: "module" });
