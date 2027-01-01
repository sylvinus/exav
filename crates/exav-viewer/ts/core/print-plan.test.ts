import { describe, expect, it } from "vitest";

import { planPrint, STRIP_PIXELS } from "./print-plan.js";

describe("the plan of a page to print", () => {
  it("cuts an A3 page at 300 dpi in strips of 16 megapixels at most, which meet", () => {
    const plan = planPrint(842, 1191);
    expect([plan.width, plan.height]).toEqual([3508, 4963]);
    expect(plan.strips).toEqual([{ y: 0, height: 4561 }, { y: 4561, height: 402 }]);
    for (const s of plan.strips) expect(plan.width * s.height).toBeLessThanOrEqual(STRIP_PIXELS);
  });

  it("draws a page past the limit at fewer dots, and not with the limit off", () => {
    expect(planPrint(10_000, 10_000, 300, 1_000_000)).toMatchObject({ width: 1000, height: 1000 });
    expect(planPrint(720, 720, 300, 0)).toMatchObject({ width: 3000, height: 3000 });
    // Never wider than a picture may be.
    expect(planPrint(14_400, 144, 300, 0).width).toBe(16_384);
  });
});
