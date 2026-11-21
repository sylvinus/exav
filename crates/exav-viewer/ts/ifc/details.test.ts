import { describe, expect, it, vi } from "vitest";

import type { ElementDetails } from "../core/types.js";
import type { ElementProperties, ModelAnswer, PropertiesRequest } from "../model/engine.js";
import { detailsOf, followDetails } from "./details.js";

const answer: ElementProperties = {
  globalId: "2O2Fr$t4X7Zf8NOew3FLOH",
  class: "IFCWALL",
  name: "Wall A",
  type: { class: "IFCWALLTYPE", name: "Basic Wall" },
  materials: ["Concrete"],
  sets: [{ name: "Pset_WallCommon", quantities: false, fromType: false, items: [{ name: "FireRating", value: "2HR", unit: "" }] }],
  truncated: false,
};

/** An engine that answers each request with `reply`, and the requests it had. */
function engine(reply: () => Promise<ModelAnswer>) {
  const calls: { request: PropertiesRequest; timeoutMs: number }[] = [];
  return {
    calls,
    call: async (request: PropertiesRequest, _transfer: Transferable[], timeoutMs: number) => {
      calls.push({ request, timeoutMs });
      return reply();
    },
  };
}

const ask = (e: ReturnType<typeof engine>, over: Partial<Parameters<typeof followDetails>[0]> = {}) => {
  const shown: (ElementDetails | "unavailable")[] = [];
  const run = followDetails({ engine: e, id: 42, maxBytes: 1000, timeoutMs: 5000, current: () => true, show: (d) => shown.push(d), ...over });
  return { shown, run };
};

describe("what the file says of the element tapped", () => {
  it("is asked of the engine for the element's instance number, within the byte limit and the timeout, and shown as answered", async () => {
    const e = engine(async () => ({ properties: answer }));
    const { shown, run } = ask(e);
    await run;
    expect(e.calls).toEqual([{ request: { kind: "ifc", properties: 42, maxBytes: 1000 }, timeoutMs: 5000 }]);
    expect(shown).toEqual([{ type: answer.type, materials: ["Concrete"], sets: answer.sets, truncated: false }]);
    // Said to be cut when the engine cut it.
    expect(detailsOf({ ...answer, truncated: true })).toMatchObject({ truncated: true });
    expect(detailsOf({ ...answer, type: null })).toMatchObject({ type: null });
  });

  it("is unavailable when the engine fails, is stopped or has no file to ask, and the page is told so", async () => {
    for (const reply of [async () => ({ properties: null }), async () => Promise.reject(new Error("destroyed")), async () => ({ stats: null })] as (() => Promise<ModelAnswer>)[]) {
      const { shown, run } = ask(engine(reply));
      await run;
      expect(shown).toEqual(["unavailable"]);
    }
    expect(detailsOf(null)).toBe("unavailable");
    expect(detailsOf(undefined)).toBe("unavailable");
  });

  it("is not shown once another element was tapped or the session is over", async () => {
    let tapped = true;
    const slow = engine(() => new Promise((resolve) => setTimeout(() => resolve({ properties: answer }), 5)));
    const show = vi.fn();
    const run = followDetails({ engine: slow, id: 1, maxBytes: 0, timeoutMs: 1, current: () => tapped, show });
    tapped = false;
    await run;
    expect(show).not.toHaveBeenCalled();
    // A failure is not shown either.
    const failing = ask(engine(async () => Promise.reject(new Error("trap"))), { current: () => false });
    await failing.run;
    expect(failing.shown).toEqual([]);
  });
});
