import { expect, it } from "vitest";

import { dragged } from "./renderer.js";

it("drags a window of fractions by fractions of itself, and one of whole numbers by whole numbers", () => {
  expect(dragged({ center: 0.5, window: 0.25 }, 512, 0)).toEqual({ center: 0.5, window: 0.5 });
  expect(dragged({ center: 0.5, window: 0.25 }, 0, -256)).toEqual({ center: 0.375, window: 0.25 });
  expect(dragged({ center: 0.5, window: 1 }, 512, 0)).toEqual({ center: 0.5, window: 2 });
  expect(dragged({ center: 40, window: 400 }, 1, 2)).toEqual({ center: 42, window: 401 });
});
