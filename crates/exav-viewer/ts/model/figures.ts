import type { WritableStore } from "../core/store.js";
import type { FiguresRequest, ModelAnswer, ModelKind, ModelMeta, ModelStats } from "./engine.js";
import { modelInfo } from "./info.js";

/**
 * Asks the engine for the figures of the model it just answered, and puts them
 * in `info` when they come (`figures` 1), or `figures` -1 when they cannot:
 * the engine failed, stopped or took longer than `timeoutMs`. The model is
 * shown either way: nothing waits for this. `done` is called once the engine
 * has nothing more to do, to let it go.
 */
export async function followFigures(o: {
  engine: { call(request: FiguresRequest, transfer: Transferable[], timeoutMs: number): Promise<ModelAnswer> };
  kind: ModelKind;
  meta: ModelMeta;
  triangles: number;
  info: WritableStore<Record<string, number>>;
  timeoutMs: number;
  /** The session is over: nothing to show it. */
  stopped: () => boolean;
  done: () => void;
}): Promise<void> {
  let stats: ModelStats | null = null;
  try {
    const answer = await o.engine.call({ kind: o.kind, measure: true }, [], o.timeoutMs);
    stats = "stats" in answer ? answer.stats : null;
  } catch {
    // Stopped, trapped or too slow: the figures are not available.
  }
  if (!o.stopped()) o.info.set(modelInfo(o.meta, o.triangles, stats ?? "failed"));
  o.done();
}
