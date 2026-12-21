// The worker that reads IFC, STL, OBJ, PLY and glTF. Named here and not in
// `engine.ts` so that a frame holds a worker only where its code asks for it:
// `engine.ts` is in the chunk of every model, the 3MF's included.
export const modelWorker = (): Worker => new Worker(new URL("./model.worker.js", import.meta.url), { type: "module" });
