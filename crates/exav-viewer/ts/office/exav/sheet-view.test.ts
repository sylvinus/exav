import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { SheetData, SheetRequest } from "./sheet-protocol.js";
import { createSheetView, type SheetView } from "./sheet-view.js";
import type { Workbook } from "./workbook.js";

// Columns of 100 pixels and rows of 20; the headers are 46 wide and 22 high.
const SHEET: SheetData = {
  rows: 50,
  cols: 10,
  gridRows: 100,
  gridCols: 26,
  defaultRowHeight: 20,
  defaultColWidth: 100,
  frozenRows: 0,
  frozenCols: 0,
  rowSizes: [[2, 0]],
  colSizes: [],
  comments: [{ row: 1, col: 1, author: "Ann", text: "<b>check</b>" }],
  links: [
    { top: 3, left: 0, bottom: 3, right: 0, url: "https://example.com/a" },
    { top: 4, left: 0, bottom: 4, right: 0, url: "javascript:alert(1)" },
    { top: 5, left: 0, bottom: 5, right: 0, location: "Second!C9" },
  ],
  merges: [[11, 1, 12, 2], [12, 3, 13, 3]],
};
const x = (col: number) => 46 + col * 100 + 50;
/** Row 2 is hidden. */
const y = (row: number) => 22 + (row > 2 ? row - 1 : row) * 20 + 10;

let asked: SheetRequest[];
let host: HTMLElement;
let view: SheetView;
/** What the engine waits for before it answers a request. */
let before: (r: SheetRequest) => Promise<void> | undefined;

beforeEach(async () => {
  asked = [];
  before = () => undefined;
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(600);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(400);
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
  const book = {
    list: { sheets: [{ name: "First" }, { name: "Second" }], active: 0, gaps: [] },
    ask: vi.fn(async (r: SheetRequest) => {
      asked.push(r);
      await before(r);
      if (r.op === "sheet") return { ...structuredClone(SHEET), ...(r.sheet === 1 && { rows: 150_000, gridRows: 150_020 }) };
      if (r.op === "cells") return `${r.top},${r.left}\t${r.bottom},${r.right}`;
      if (r.op === "content") return { text: `${r.row},${r.col}`, ...(r.col === 1 && { formula: "A1*2" }) };
      if (r.op === "draw") return { image: new ArrayBuffer(r.width * r.height * 4), gaps: "" };
      return null;
    }),
    destroy() {},
  } as unknown as Workbook;
  host = document.body.appendChild(document.createElement("div"));
  view = createSheetView(host, book, { name: "a.xlsx", minZoom: 0.25, maxZoom: 4 }, { onError: (e) => { throw e; }, onGaps() {}, onSheet() {}, onWidth: widened });
  await vi.waitFor(() => expect(view.data()).not.toBeNull());
});
const widened = vi.fn();
afterEach(() => {
  widened.mockClear();
  view.destroy();
  host.remove();
  vi.restoreAllMocks();
});

const scroller = () => host.querySelector<HTMLElement>(".exav-viewer-sheet-scroller")!;
const pointer = (type: string, at: [number, number], more: object = {}) => scroller().dispatchEvent(new MouseEvent(type, { clientX: at[0], clientY: at[1], button: 0, bubbles: true, cancelable: true, ...more }));
const click = (at: [number, number]) => (pointer("pointerdown", at), pointer("pointerup", at));
const key = (name: string, more: object = {}) => scroller().dispatchEvent(new KeyboardEvent("keydown", { key: name, bubbles: true, cancelable: true, ...more }));

describe("a sheet on screen", () => {
  it("selects the cells dragged across, and a copy takes their text", async () => {
    pointer("pointerdown", [x(1), y(0)]);
    pointer("pointermove", [x(3), y(4)]);
    pointer("pointerup", [x(3), y(4)]);
    expect(view.selection()).toEqual({ top: 0, left: 1, bottom: 4, right: 3 });
    await vi.waitFor(() => expect(host.querySelector(".exav-viewer-sheet-said")!.textContent).toBe("B1:D5"));
    const copy = Object.assign(new Event("copy", { bubbles: true, cancelable: true }), { clipboardData: { setData: vi.fn() } });
    scroller().dispatchEvent(copy);
    expect(copy.clipboardData.setData).toHaveBeenCalledWith("text/plain", "0,1\t4,3");
    expect(copy.defaultPrevented).toBe(true);
  });

  it("reads a selection being dragged once at a time, and only when it changes", async () => {
    await vi.waitFor(() => expect(view.sheets.get().selected?.range).toBe("A1"));
    asked.length = 0;
    let answer = () => {};
    before = (r) => (r.op === "cells" ? new Promise((resolve) => (answer = resolve)) : undefined);
    const reads = () => asked.filter((r) => r.op === "cells");
    pointer("pointerdown", [x(1), y(0)]);
    for (let row = 1; row < 10; row++) pointer("pointermove", [x(1), y(row)]);
    expect(reads()).toHaveLength(1);
    before = () => undefined;
    answer();
    await vi.waitFor(() => expect(view.sheets.get().selected?.range).toBe("B1:B10"));
    expect(reads().at(-1)).toMatchObject({ top: 0, bottom: 9 });
    expect(reads()).toHaveLength(2);
    // Within the same cell.
    pointer("pointermove", [x(1) + 3, y(9) + 2]);
    await new Promise((resolve) => setTimeout(resolve));
    expect(reads()).toHaveLength(2);
  });

  it("shows the sheet asked for last, whichever is read first", async () => {
    let answer = () => {};
    before = (r) => (r.op === "sheet" ? new Promise((resolve) => (answer = resolve)) : undefined);
    const second = view.sheets.select(1);
    await view.sheets.select(0);
    answer();
    await second;
    expect(view.current()).toBe(0);
    expect(view.sheets.get().current).toBe(0);
  });

  it("marks only the matches and comments in view", () => {
    const clip = vi.fn();
    const ctx = new Proxy({}, { get: (_, key) => (key === "clip" ? clip : () => {}), set: () => true });
    vi.mocked(HTMLCanvasElement.prototype.getContext).mockReturnValue(ctx as never);
    const clips = (matches: [number, number][]) => {
      clip.mockClear();
      view.mark(matches, -1);
      return clip.mock.calls.length;
    };
    const none = clips([]);
    expect(clips([[3, 1]])).toBe(none + 1);
    expect(clips([[90, 1], [3, 20]])).toBe(none);
    // The comment is at row 1.
    scroller().scrollTop = 400;
    expect(clips([])).toBe(none - 1);
  });

  it("selects a whole column, a whole row or all of it by the headers", async () => {
    click([x(2), 5]);
    expect(view.selection()).toEqual({ top: 0, left: 2, bottom: 99, right: 2 });
    click([10, y(3)]);
    expect(view.selection()).toEqual({ top: 3, left: 0, bottom: 3, right: 25 });
    click([10, 5]);
    expect(view.selection()).toEqual({ top: 0, left: 0, bottom: 99, right: 25 });
    // Read as far as the sheet is used.
    await vi.waitFor(() => expect(asked.filter((r) => r.op === "cells").at(-1)).toEqual({ op: "cells", sheet: 0, top: 0, left: 0, bottom: 49, right: 9 }));
  });

  it("extends whole columns and rows with Shift or by dragging, and takes all of it with Ctrl+A", () => {
    click([x(3), 5]);
    pointer("pointerdown", [x(1), 5], { shiftKey: true });
    pointer("pointerup", [x(1), 5], { shiftKey: true });
    expect(view.selection()).toEqual({ top: 0, left: 1, bottom: 99, right: 3 });
    pointer("pointerdown", [10, y(3)]);
    pointer("pointermove", [x(2), y(5)]);
    pointer("pointerup", [x(2), y(5)]);
    expect(view.selection()).toEqual({ top: 3, left: 0, bottom: 5, right: 25 });
    pointer("pointermove", [10, y(8)]);
    expect(view.selection().bottom).toBe(5);
    expect(key("a", { ctrlKey: true })).toBe(false);
    expect(view.selection()).toEqual({ top: 0, left: 0, bottom: 99, right: 25 });
  });

  it("takes a merged cell whole, as one, and steps over it", async () => {
    click([x(2), y(12)]);
    expect(view.selection()).toEqual({ top: 11, left: 1, bottom: 12, right: 2 });
    await vi.waitFor(() => expect(view.sheets.get().selected).toEqual({ range: "B12", text: "11,1", formula: "A1*2", copies: true }));
    expect(asked.filter((r) => r.op === "cells").at(-1)).toMatchObject({ top: 11, left: 1, bottom: 11, right: 1 });
    // Looked for by the key and by the selection, not at each row of the merged cell.
    const looked = vi.spyOn(view.data()!.merges, "find");
    key("ArrowDown");
    expect(view.selection()).toEqual({ top: 13, left: 2, bottom: 13, right: 2 });
    expect(looked.mock.calls.length).toBeLessThanOrEqual(2);
    click([x(2), y(12)]);
    key("ArrowUp");
    expect(view.selection()).toEqual({ top: 10, left: 2, bottom: 10, right: 2 });
    // One that a merged cell taken in brings in turn.
    pointer("pointerdown", [x(1), y(10)]);
    pointer("pointermove", [x(3), y(11)]);
    pointer("pointerup", [x(3), y(11)]);
    expect(view.selection()).toEqual({ top: 10, left: 1, bottom: 13, right: 3 });
  });

  it("says where the selection is, what its first cell holds, and that it is too large to copy", async () => {
    const said = (selected: object) => vi.waitFor(() => expect(view.sheets.get().selected).toEqual(selected));
    await said({ range: "A1", text: "0,0", copies: true });
    view.select({ row: 4, col: 3 }, { row: 1, col: 0 });
    await said({ range: "A2:D5", text: "4,3", copies: true });
    click([x(0), 5]);
    await said({ range: "A:A", text: "0,0", copies: true });
    click([10, y(3)]);
    await said({ range: "4:4", text: "3,0", copies: true });
    await view.sheets.select(1);
    click([x(0), 5]);
    await said({ range: "A:A", text: "0,0", copies: false });
    const copy = Object.assign(new Event("copy", { bubbles: true, cancelable: true }), { clipboardData: { setData: vi.fn() } });
    scroller().dispatchEvent(copy);
    expect([copy.defaultPrevented, copy.clipboardData.setData.mock.calls]).toEqual([true, []]);
  });

  it("has something selected in the page when the copy keys are pressed, for Firefox to say `copy`", () => {
    window.getSelection()!.removeAllRanges();
    key("c", { ctrlKey: true });
    expect(scroller().contains(window.getSelection()!.anchorNode)).toBe(true);
    expect(window.getSelection()!.isCollapsed).toBe(false);
  });

  it("shows an empty grid past the used area, and says where it is as a share of that area", async () => {
    await vi.waitFor(() => expect(view.viewport.get()?.region).toMatchObject({ x: 0, y: 0, width: 554 / 1000, height: 378 / 980 }));
    scroller().scrollLeft = 1000;
    scroller().dispatchEvent(new Event("scroll"));
    await vi.waitFor(() => expect(view.viewport.get()).toBeNull());
    view.select({ row: 0, col: 20 });
    expect(view.selection()).toEqual({ top: 0, left: 20, bottom: 0, right: 20 });
  });

  it("draws nothing past the end of the grid", async () => {
    scroller().scrollLeft = 2600 - 300;
    scroller().dispatchEvent(new Event("scroll"));
    await vi.waitFor(() => expect(asked.filter((r) => r.op === "draw").at(-1)).toMatchObject({ x: 2300, y: 0, width: 300, height: 378 }));
  });

  it("moves with the arrows over hidden rows, extends with Shift, and stops at the edges", () => {
    view.select({ row: 1, col: 0 });
    key("ArrowDown");
    expect(view.selection()).toEqual({ top: 3, left: 0, bottom: 3, right: 0 });
    key("ArrowRight", { shiftKey: true });
    expect(view.selection()).toEqual({ top: 3, left: 0, bottom: 3, right: 1 });
    view.select({ row: 0, col: 0 });
    key("ArrowUp");
    expect(view.selection()).toEqual({ top: 0, left: 0, bottom: 0, right: 0 });
  });

  it("takes a finger's tap, not its pan", () => {
    const finger = (type: string, at: [number, number]) => {
      const e = new MouseEvent(type, { clientX: at[0], clientY: at[1], button: 0, bubbles: true, cancelable: true });
      scroller().dispatchEvent(Object.defineProperty(e, "pointerType", { value: "touch" }));
      return e;
    };
    expect(finger("pointerdown", [x(1), y(1)]).defaultPrevented).toBe(false);
    finger("pointermove", [x(3), y(4)]);
    finger("pointerup", [x(3), y(4)]);
    finger("pointerdown", [x(1), y(1)]);
    finger("pointercancel", [x(1), y(1)]);
    finger("pointerup", [x(1), y(1)]);
    expect(view.selection()).toEqual({ top: 0, left: 0, bottom: 0, right: 0 });
    finger("pointerdown", [x(1), y(1)]);
    finger("pointerup", [x(1) + 3, y(1)]);
    expect(view.selection()).toEqual({ top: 1, left: 1, bottom: 1, right: 1 });
  });

  it("zooms about two fingers and follows them", () => {
    const touch = (type: string, ...at: [number, number][]) => {
      const e = new Event(type, { bubbles: true, cancelable: true });
      scroller().dispatchEvent(Object.assign(e, { touches: at.map(([clientX, clientY]) => ({ clientX, clientY })) }));
      return e;
    };
    scroller().scrollLeft = 100;
    scroller().scrollTop = 50;
    touch("touchstart", [200, 100], [300, 100]);
    expect(touch("touchmove", [150, 100], [350, 100]).defaultPrevented).toBe(true);
    expect(view.zoom.get().scale).toBe(2);
    // 350 pixels into the sheet at 1, 700 at 2, still under 250.
    expect([scroller().scrollLeft, scroller().scrollTop]).toEqual([450, 200]);
    touch("touchmove", [170, 110], [370, 110]);
    expect(view.zoom.get().scale).toBe(2);
    expect([scroller().scrollLeft, scroller().scrollTop]).toEqual([430, 190]);
    touch("touchmove", [180, 110], [380, 110]);
    expect([scroller().scrollLeft, scroller().scrollTop]).toEqual([420, 190]);
    touch("touchend", [170, 110]);
    expect(touch("touchmove", [170, 110]).defaultPrevented).toBe(false);
    expect(view.zoom.get().scale).toBe(2);
  });

  it("makes a column as wide as its edge is dragged, here and in the engine", async () => {
    const edge = 46 + 200;
    pointer("pointerdown", [edge, 5]);
    pointer("pointermove", [edge + 30, 5]);
    pointer("pointerup", [edge + 30, 5]);
    expect(asked.find((r) => r.op === "width")).toEqual({ op: "width", sheet: 0, col: 1, width: 130 });
    expect(view.data()!.colSizes).toEqual([[1, 130]]);
    await vi.waitFor(() => expect(host.querySelector<HTMLElement>(".exav-viewer-sheet-spacer")!.style.width).toBe("2676px"));
    expect(widened.mock.calls).toEqual([[0]]);
  });

  it("shows a comment as text over its cell", () => {
    const comment = host.querySelector<HTMLElement>(".exav-viewer-sheet-comment")!;
    pointer("pointermove", [x(1), y(1)]);
    expect(comment.hidden).toBe(false);
    expect(comment.textContent).toBe("Ann<b>check</b>");
    expect(comment.querySelector("b")).toBeNull();
    pointer("pointermove", [x(4), y(1)]);
    expect(comment.hidden).toBe(true);
  });

  it("opens a web link, never a script, and goes to a place in the workbook", async () => {
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    click([x(0), y(4)]);
    expect(open).not.toHaveBeenCalled();
    click([x(0), y(3)]);
    expect(open).toHaveBeenCalledWith("https://example.com/a", "_blank", "noopener,noreferrer");
    click([x(0), y(5)]);
    await vi.waitFor(() => expect(view.selection()).toEqual({ top: 8, left: 2, bottom: 8, right: 2 }));
    expect(view.current()).toBe(1);
  });
});
