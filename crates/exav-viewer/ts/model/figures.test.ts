import { describe, expect, it } from "vitest";

import { writable } from "../core/store.js";
import type { FiguresRequest, ModelAnswer, ModelMeta, ModelStats } from "./engine.js";
import { followFigures } from "./figures.js";
import { modelInfo } from "./info.js";

const meta = { origin: [0, 0, 0], bounds: [0, 0, 0, 1, 2, 3], framing: null, batches: [], elements: [], nodes: [], warnings: { unsupported: {}, invalid: 0, booleansSkipped: 0, truncated: 0, damaged: false } } as ModelMeta;
const stats: ModelStats = { triangles: 12, noArea: 0, vertices: 8, area: 22, volume: 6, shells: 1, openEdges: 0, nonManifoldEdges: 0, flippedEdges: 0, partial: false };

/** An engine whose answer the test gives when it likes. */
function engine() {
  const asked: FiguresRequest[] = [];
  let answer!: { resolve: (a: ModelAnswer) => void; reject: (e: Error) => void };
  return {
    asked,
    call: (request: FiguresRequest, _transfer: Transferable[], timeoutMs: number) => {
      asked.push(request);
      expect(timeoutMs).toBe(5000);
      return new Promise<ModelAnswer>((resolve, reject) => (answer = { resolve, reject }));
    },
    answer: () => answer,
  };
}

function setup() {
  const e = engine();
  const info = writable(modelInfo(meta, 12, "waiting"));
  let released = 0;
  let over = false;
  const done = followFigures({ engine: e, kind: "stl", meta, triangles: 12, info, timeoutMs: 5000, stopped: () => over, done: () => void released++ });
  return { e, info, done, released: () => released, end: () => (over = true) };
}

describe("the figures of a part, asked after the model is shown", () => {
  it("wait for the engine and leave the model's own info as it was", async () => {
    const s = setup();
    expect(s.e.asked).toEqual([{ kind: "stl", measure: true }]);
    await Promise.resolve();
    expect(s.info.get()).toEqual(modelInfo(meta, 12, "waiting"));
    expect(s.released()).toBe(0);
    s.e.answer().resolve({ stats });
    await s.done;
    expect(s.info.get()).toEqual(modelInfo(meta, 12, stats));
    // The engine is let go once it has answered.
    expect(s.released()).toBe(1);
  });

  it("are not available when the engine fails or stops (a trap, a timeout), and the engine is let go", async () => {
    const s = setup();
    s.e.answer().reject(new Error("no answer within 5000 ms"));
    await s.done;
    expect(s.info.get()).toEqual(modelInfo(meta, 12, "failed"));
    expect(s.released()).toBe(1);
  });

  it("are not available when the engine has none (it was replaced, or kept nothing)", async () => {
    const s = setup();
    s.e.answer().resolve({ stats: null });
    await s.done;
    expect(s.info.get().figures).toBe(-1);
  });

  it("are not shown to a session that is over", async () => {
    const s = setup();
    s.end();
    s.e.answer().resolve({ stats });
    await s.done;
    expect(s.info.get().figures).toBe(0);
    expect(s.released()).toBe(1);
  });
});
