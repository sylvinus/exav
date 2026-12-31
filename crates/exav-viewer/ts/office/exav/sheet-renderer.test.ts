import { afterEach, expect, it, vi } from "vitest";

import type { RenderContext, Status } from "../../core/types.js";
import type { OfficeViewOptions } from "./options.js";
import { sheetRenderer } from "./sheet-renderer.js";
import type { SheetRequest } from "./sheet-protocol.js";

const ask = vi.hoisted(() => vi.fn());
vi.mock("./workbook.js", () => ({ openWorkbook: async () => ({ list: { sheets: [{ name: "One" }], active: 0, gaps: [] }, ask, destroy() {} }) }));

/** What a tile leaves out. */
const drawn = { gaps: "" };
const SHEET = { rows: 5, cols: 5, gridRows: 20, gridCols: 20, defaultRowHeight: 20, defaultColWidth: 100, frozenRows: 0, frozenCols: 0, rowSizes: [], colSizes: [], comments: [], links: [], merges: [] };

async function mounted() {
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(600);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(400);
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
  ask.mockImplementation(async (r: SheetRequest) => {
    if (r.op === "sheet") return structuredClone(SHEET);
    if (r.op === "find") throw new Error("the engine stopped");
    if (r.op === "content") return { text: "" };
    if (r.op === "draw") return { image: new ArrayBuffer(r.width * r.height * 4), gaps: drawn.gaps };
    return "";
  });
  const host = document.body.appendChild(document.createElement("div"));
  const ctx = { source: { bytes: async () => new Uint8Array(4) }, signal: new AbortController().signal, status: (_: Status) => {}, file: { name: "a.xlsx" }, options: {} } as unknown as RenderContext<OfficeViewOptions>;
  const at = await sheetRenderer(false).mount(host, ctx);
  await vi.waitFor(() => expect(at.controllers.viewport!.get()).not.toBeNull());
  return { host, at };
}

afterEach(() => vi.restoreAllMocks());

it("says once for each sheet that its characters are in no font", async () => {
  drawn.gaps = "a font is missing: its text is not drawn as written";
  const { at } = await mounted();
  drawn.gaps = "";
  await vi.waitFor(() => expect(at.controllers.warnings!.get()).toEqual([{ key: "pdf_font_missing", count: 1 }]));
  at.destroy();
});

it("a find that fails does not stay searching", async () => {
  const { at } = await mounted();
  vi.spyOn(console, "warn").mockImplementation(() => {});
  at.controllers.find!.setQuery("a");
  expect(at.controllers.find!.get().searching).toBe(true);
  await vi.waitFor(() => expect(at.controllers.find!.get()).toMatchObject({ query: "a", count: 0, searching: false }));
  at.destroy();
});

it("a picture made after a column was widened has the new width", async () => {
  const { host, at } = await mounted();
  const reads = () => ask.mock.calls.filter(([r]) => (r as SheetRequest).op === "sheet").length;
  // No canvas here: only what is asked of the engine is looked at.
  const picture = () => at.controllers.pictures!.raster(1, { longEdge: 10 }).catch(() => {});
  await picture();
  await picture();
  const first = reads();
  const scroller = host.querySelector(".exav-viewer-sheet-scroller")!;
  for (const [type, clientX] of [["pointerdown", 146], ["pointermove", 176], ["pointerup", 176]] as const) scroller.dispatchEvent(new MouseEvent(type, { clientX, clientY: 5, button: 0, bubbles: true }));
  await vi.waitFor(() => expect(ask.mock.calls.some(([r]) => (r as SheetRequest).op === "width")).toBe(true));
  await new Promise((resolve) => setTimeout(resolve));
  await picture();
  expect(reads()).toBe(first + 1);
  at.destroy();
});
