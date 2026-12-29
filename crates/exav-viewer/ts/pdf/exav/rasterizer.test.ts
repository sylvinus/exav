import { expect, it, vi } from "vitest";

import { createPdfRasterizer } from "../index.js";
import { createPdfEngine } from "./open.js";

vi.mock("./open.js", () => ({ createPdfEngine: vi.fn(() => ({ destroy() {} })) }));

it("gives the engine the fonts", () => {
  const fonts = { url: "/fonts/cjk/" };
  createPdfRasterizer({ fonts });
  expect(createPdfEngine).toHaveBeenCalledWith(expect.objectContaining({ fonts }));
});
