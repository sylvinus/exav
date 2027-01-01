/**
 * A workbook on screen: a scrolling grid with frozen panes and headers, drawn
 * by the engine for what is in view; selection and copy, links, comments,
 * column widths by dragging, find. Only `textContent` takes what the file says.
 */
import type { RectPlan } from "../../core/pictures.js";
import { bitmapOf, createCanvas, release } from "../../core/raster.js";
import { writable } from "../../core/store.js";
import type { RasterRect, SheetsController, Viewport, ViewportController, ZoomController } from "../../core/types.js";
import { followTarget } from "../../frame/protocol.js";
import { columnName, createAxis, parseLocation, type Axis } from "./geometry.js";
import type { Drawn, SheetData } from "./sheet-protocol.js";
import type { Workbook } from "./workbook.js";

const HEADER_WIDTH = 46;
const HEADER_HEIGHT = 22;
/** How near a column's edge a press takes it, in screen pixels. */
const GRIP = 5;
/** How far a finger may move in a tap, in screen pixels. */
const TAP = 10;
const MIN_COLUMN = 8;
/** The most cells a copy takes. */
export const MAX_COPIED_CELLS = 100_000;

export interface Cell {
  row: number;
  col: number;
}

export interface SheetView {
  sheets: SheetsController;
  zoom: ZoomController;
  viewport: ViewportController;
  /** The sheet shown. */
  current(): number;
  data(): SheetData | null;
  select(anchor: Cell, focus?: Cell): void;
  selection(): { top: number; left: number; bottom: number; right: number };
  /** Matches of a find: `[row, col]` of the sheet shown; `at` is outlined. */
  mark(matches: readonly [number, number][], at: number): void;
  reveal(cell: Cell): void;
  resize(): void;
  destroy(): void;
}

interface Grid {
  data: SheetData;
  rows: Axis;
  cols: Axis;
}

const gridOf = (data: SheetData): Grid => ({ data, rows: createAxis(data.gridRows, data.defaultRowHeight, data.rowSizes), cols: createAxis(data.gridCols, data.defaultColWidth, data.colSizes) });

export function createSheetView(
  host: HTMLElement,
  book: Workbook,
  options: { name?: string; minZoom: number; maxZoom: number },
  hooks: { onError(error: unknown): void; onGaps(gaps: string, sheet: number): void; onSheet(index: number): void; /** The engine has a column's new width. */ onWidth(sheet: number): void },
): SheetView {
  const el = <K extends keyof HTMLElementTagNameMap>(tag: K, className: string) => Object.assign(document.createElement(tag), { className });
  const root = el("div", "exav-viewer-sheet");
  const scroller = el("div", "exav-viewer-sheet-scroller");
  scroller.tabIndex = 0;
  scroller.setAttribute("role", "region");
  if (options.name) scroller.setAttribute("aria-label", options.name);
  const spacer = el("div", "exav-viewer-sheet-spacer");
  const cells = el("canvas", "exav-viewer-sheet-cells");
  const over = el("canvas", "exav-viewer-sheet-overlay");
  const comment = el("div", "exav-viewer-sheet-comment");
  comment.hidden = true;
  /** What a screen reader hears of the selection: the drawing says nothing. */
  const said = el("div", "exav-viewer-sheet-said");
  said.setAttribute("aria-live", "polite");
  /** What the page has selected while the cells are copied. */
  const held = Object.assign(el("span", "exav-viewer-sheet-held"), { textContent: " " });
  held.setAttribute("aria-hidden", "true");
  scroller.append(spacer, held);
  root.append(cells, over, scroller, comment, said);
  host.append(root);

  let grid: Grid | null = null;
  let current = 0;
  let zoom = 1;
  let anchor: Cell = { row: 0, col: 0 };
  let focus: Cell = anchor;
  let marks: { matches: readonly [number, number][]; at: number } = { matches: [], at: -1 };
  /** The selection's text, read ahead: a `copy` event takes it at once. */
  let copied = "";
  let reading = false;
  let readAgain = false;
  let destroyed = false;

  const sheets = writable<ReturnType<SheetsController["get"]>>({ items: book.list.sheets.map((s, index) => ({ index, ...s })), current: book.list.active });
  const zoomState = writable({ scale: 1, min: options.minZoom, max: options.maxZoom });
  const viewport = writable<Viewport | null>(null);

  const viewSize = () => ({ width: scroller.clientWidth, height: scroller.clientHeight });
  /** Screen pixels of the headers and the frozen rows and columns. */
  const fixed = () => {
    const left = HEADER_WIDTH * zoom;
    const top = HEADER_HEIGHT * zoom;
    return { left, top, x: left + grid!.cols.offset(grid!.data.frozenCols) * zoom, y: top + grid!.rows.offset(grid!.data.frozenRows) * zoom };
  };
  /** Where a column starts on screen. */
  const screenX = (col: number) => fixed().left + grid!.cols.offset(col) * zoom - (col < grid!.data.frozenCols ? 0 : scroller.scrollLeft);
  const screenY = (row: number) => fixed().top + grid!.rows.offset(row) * zoom - (row < grid!.data.frozenRows ? 0 : scroller.scrollTop);
  const colAt = (x: number) => {
    const f = fixed();
    return grid!.cols.at((x - f.left + (x < f.x ? 0 : scroller.scrollLeft)) / zoom);
  };
  const rowAt = (y: number) => {
    const f = fixed();
    return grid!.rows.at((y - f.top + (y < f.y ? 0 : scroller.scrollTop)) / zoom);
  };

  // ── the cells, drawn by the engine ──
  let drawing = false;
  let stale = false;
  const draw = async () => {
    if (drawing) return void (stale = true);
    drawing = true;
    try {
      do {
        stale = false;
        await drawOnce();
      } while (stale && !destroyed);
    } catch (error) {
      if (!destroyed) hooks.onError(error);
    } finally {
      drawing = false;
    }
  };

  const drawOnce = async () => {
    const g = grid;
    const sheet = current;
    const view = viewSize();
    if (!g || !view.width || !view.height) return;
    const dpr = window.devicePixelRatio || 1;
    const scale = zoom * dpr;
    const f = fixed();
    const px = (v: number) => Math.round(v * dpr);
    // Frozen rows and columns stay; the rest moves with the scrollbars, and
    // nothing is drawn past the grid's end.
    const right = Math.min(view.width, screenX(g.cols.count));
    const bottom = Math.min(view.height, screenY(g.rows.count));
    const across = [
      { to: f.left, width: f.x - f.left, from: 0 },
      { to: f.x, width: right - f.x, from: f.x - f.left + scroller.scrollLeft },
    ];
    const down = [
      { to: f.top, width: f.y - f.top, from: 0 },
      { to: f.y, width: bottom - f.y, from: f.y - f.top + scroller.scrollTop },
    ];
    const parts: { x: number; y: number; width: number; height: number; image: ArrayBuffer }[] = [];
    for (const row of down) {
      for (const col of across) {
        const width = px(col.width);
        const height = px(row.width);
        if (width < 1 || height < 1) continue;
        const drawn = await book.ask<"draw">({ op: "draw", sheet, scale, x: px(col.from), y: px(row.from), width, height });
        if (destroyed || grid !== g) return;
        hooks.onGaps(drawn.gaps, sheet);
        parts.push({ x: px(col.to), y: px(row.to), width, height, image: drawn.image });
      }
    }
    // Resized and filled in one task: the old picture stays until the new one is there.
    cells.width = px(view.width);
    cells.height = px(view.height);
    const ctx = cells.getContext("2d");
    if (!ctx) return;
    for (const p of parts) ctx.putImageData(new ImageData(new Uint8ClampedArray(p.image), p.width, p.height), p.x, p.y);
  };

  // ── headers, selection, matches and comment marks, drawn here ──
  const paintOver = () => {
    const g = grid;
    const view = viewSize();
    if (!g || !view.width || !view.height) return;
    const dpr = window.devicePixelRatio || 1;
    over.width = Math.round(view.width * dpr);
    over.height = Math.round(view.height * dpr);
    const ctx = over.getContext("2d");
    if (!ctx) return;
    ctx.scale(dpr, dpr);
    const f = fixed();
    const inPane = (row: number, col: number, paint: () => void) => {
      ctx.save();
      ctx.beginPath();
      const x = col < g.data.frozenCols ? f.left : f.x;
      const y = row < g.data.frozenRows ? f.top : f.y;
      ctx.rect(x, y, view.width - x, view.height - y);
      ctx.clip();
      paint();
      ctx.restore();
    };
    const box = (row: number, col: number) => ({ x: screenX(col), y: screenY(row), w: g.cols.size(col) * zoom, h: g.rows.size(row) * zoom });
    const inView = (b: ReturnType<typeof box>) => b.w > 0 && b.h > 0 && b.x < view.width && b.y < view.height && b.x + b.w > f.left && b.y + b.h > f.top;
    const sel = selection();
    const from = box(sel.top, sel.left);
    const to = box(sel.bottom, sel.right);
    inPane(sel.top, sel.left, () => {
      ctx.fillStyle = "rgba(37, 99, 235, 0.12)";
      ctx.strokeStyle = "#2563eb";
      ctx.lineWidth = 2;
      const rect = [from.x, from.y, to.x + to.w - from.x, to.y + to.h - from.y] as const;
      ctx.fillRect(...rect);
      ctx.strokeRect(...rect);
    });
    marks.matches.forEach(([row, col], i) => {
      const b = box(row, col);
      if (!inView(b)) return;
      inPane(row, col, () => {
        ctx.fillStyle = i === marks.at ? "rgba(249, 115, 22, 0.45)" : "rgba(250, 204, 21, 0.4)";
        ctx.fillRect(b.x, b.y, b.w, b.h);
      });
    });
    for (const c of g.data.comments) {
      const b = box(c.row, c.col);
      if (!inView(b)) continue;
      inPane(c.row, c.col, () => {
        ctx.fillStyle = "#dc2626";
        ctx.beginPath();
        ctx.moveTo(b.x + b.w - 7 * zoom, b.y);
        ctx.lineTo(b.x + b.w, b.y);
        ctx.lineTo(b.x + b.w, b.y + 7 * zoom);
        ctx.fill();
      });
    }
    // Headers.
    ctx.font = `${12 * zoom}px sans-serif`;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    const header = (x: number, y: number, w: number, h: number, label: string, on: boolean) => {
      ctx.fillStyle = on ? "#dbeafe" : "#f3f4f6";
      ctx.fillRect(x, y, w, h);
      ctx.strokeStyle = "#d1d5db";
      ctx.lineWidth = 1;
      ctx.strokeRect(x + 0.5, y + 0.5, w, h);
      ctx.fillStyle = "#374151";
      ctx.fillText(label, x + w / 2, y + h / 2);
    };
    const strip = (axis: Axis, frozen: number, at: (i: number) => number, start: number, room: number, scrolled: number, one: (i: number, position: number, size: number) => void) => {
      const run = (first: number, end: number, low: number) => {
        ctx.save();
        ctx.beginPath();
        if (axis === g.cols) ctx.rect(low, 0, view.width - low, f.top);
        else ctx.rect(0, low, f.left, view.height - low);
        ctx.clip();
        for (let i = first; i < end && at(i) < room; i++) if (axis.size(i)) one(i, at(i), axis.size(i) * zoom);
        ctx.restore();
      };
      run(axis.at(axis.offset(frozen) + scrolled / zoom), axis.count, start);
      run(0, frozen, axis === g.cols ? f.left : f.top);
    };
    strip(g.cols, g.data.frozenCols, screenX, f.x, view.width, scroller.scrollLeft, (col, x, w) => header(x, 0, w, f.top, columnName(col), col >= sel.left && col <= sel.right));
    strip(g.rows, g.data.frozenRows, screenY, f.y, view.height, scroller.scrollTop, (row, y, h) => header(0, y, f.left, h, String(row + 1), row >= sel.top && row <= sel.bottom));
    header(0, 0, f.left, f.top, "", false);
  };

  const publishView = () => {
    const g = grid;
    const view = viewSize();
    if (!g || !view.width) return viewport.set(null);
    // Shares of the used area, as `sheetPicture` takes them.
    const width = g.cols.offset(g.data.cols) || 1;
    const height = g.rows.offset(g.data.rows) || 1;
    const x = scroller.scrollLeft / zoom / width;
    const y = scroller.scrollTop / zoom / height;
    if (x >= 1 || y >= 1) return viewport.set(null);
    const region: RasterRect = { x, y, width: Math.min(1 - x, (view.width - fixed().left) / zoom / width), height: Math.min(1 - y, (view.height - fixed().top) / zoom / height) };
    viewport.set({ space: "page", page: current + 1, region });
  };

  let frame = 0;
  const update = () => {
    if (frame || destroyed) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      paintOver();
      publishView();
      void draw();
    });
  };

  const layout = () => {
    if (!grid) return;
    spacer.style.width = `${(HEADER_WIDTH + grid.cols.offset(grid.cols.count)) * zoom}px`;
    spacer.style.height = `${(HEADER_HEIGHT + grid.rows.offset(grid.rows.count)) * zoom}px`;
    update();
  };

  // ── selection ──
  let selected = { top: 0, left: 0, bottom: 0, right: 0 };
  const selection = () => selected;
  const whole = (sel: typeof selected) => ({ rows: sel.left === 0 && sel.right === grid!.cols.count - 1, cols: sel.top === 0 && sel.bottom === grid!.rows.count - 1 });
  const mergeAt = (c: Cell) => grid!.data.merges.find(([top, left, bottom, right]) => c.row >= top && c.row <= bottom && c.col >= left && c.col <= right);
  /** From the anchor to the focus, with the whole of each merged cell it touches. */
  const readRange = () => {
    const sel = { top: Math.min(anchor.row, focus.row), left: Math.min(anchor.col, focus.col), bottom: Math.max(anchor.row, focus.row), right: Math.max(anchor.col, focus.col) };
    const { rows, cols } = whole(sel);
    let grown = !rows && !cols;
    for (let round = 0; grown && round < 100; round++) {
      grown = false;
      for (const [top, left, bottom, right] of grid!.data.merges) {
        if (top > sel.bottom || bottom < sel.top || left > sel.right || right < sel.left) continue;
        if (top >= sel.top && bottom <= sel.bottom && left >= sel.left && right <= sel.right) continue;
        sel.top = Math.min(sel.top, top);
        sel.left = Math.min(sel.left, left);
        sel.bottom = Math.max(sel.bottom, bottom);
        sel.right = Math.max(sel.right, right);
        grown = true;
      }
    }
    selected = sel;
  };
  /** One reading at a time, the last selection's following it: a drag would keep the engine from drawing. */
  const readSelection = () => {
    copied = "";
    if (reading) return void (readAgain = true);
    reading = true;
    const sheet = current;
    const sel = selected;
    const { rows, cols } = whole(sel);
    const first = mergeAt(anchor);
    const from = first ? { row: first[0], col: first[1] } : anchor;
    // A merged cell is one, and holds what its first does.
    const one = sel.top === (first?.[0] ?? sel.bottom) && sel.left === (first?.[1] ?? sel.right) && sel.bottom === (first?.[2] ?? sel.top) && sel.right === (first?.[3] ?? sel.left);
    // A whole column of the grid is as many cells as the sheet uses of it.
    const bottom = one ? sel.top : Math.max(sel.top, Math.min(sel.bottom, grid!.data.rows - 1));
    const right = one ? sel.left : Math.max(sel.left, Math.min(sel.right, grid!.data.cols - 1));
    const copies = (bottom - sel.top + 1) * (right - sel.left + 1) <= MAX_COPIED_CELLS;
    const [start, end] = [columnName(sel.left), columnName(sel.right)];
    const range = one ? `${start}${sel.top + 1}` : cols && !rows ? `${start}:${end}` : rows && !cols ? `${sel.top + 1}:${sel.bottom + 1}` : `${start}${sel.top + 1}:${end}${sel.bottom + 1}`;
    void Promise.all([
      copies ? book.ask<"cells">({ op: "cells", sheet, top: sel.top, left: sel.left, bottom, right }) : "",
      book.ask<"content">({ op: "content", sheet, row: from.row, col: from.col }),
    ]).then(
      ([text, content]) => {
        if (readAgain || destroyed) return;
        copied = text;
        said.textContent = one ? `${range} ${text}` : range;
        sheets.update((s) => ({ ...s, selected: { range, ...content, copies } }));
      },
      (error) => {
        if (!destroyed) console.warn("office: the cells could not be read", error);
      },
    ).finally(() => {
      reading = false;
      if (!readAgain || destroyed) return;
      readAgain = false;
      readSelection();
    });
  };
  const clamp = (c: Cell): Cell => ({ row: Math.max(0, Math.min(grid!.rows.count - 1, c.row)), col: Math.max(0, Math.min(grid!.cols.count - 1, c.col)) });
  const select = (from: Cell, to: Cell = from) => {
    if (!grid) return;
    anchor = clamp(from);
    focus = clamp(to);
    readRange();
    readSelection();
    paintOver();
  };
  /** Whole columns or rows, from the anchor's to `to`'s. */
  const selectLines = (kind: "columns" | "rows", from: Cell, to: Cell) => {
    const last = { row: grid!.rows.count - 1, col: grid!.cols.count - 1 };
    if (kind === "columns") select({ row: 0, col: from.col }, { row: last.row, col: to.col });
    else select({ row: from.row, col: 0 }, { row: to.row, col: last.col });
  };

  const reveal = (cell: Cell) => {
    if (!grid) return;
    const c = clamp(cell);
    const f = fixed();
    const view = viewSize();
    if (c.col >= grid.data.frozenCols) {
      const x = screenX(c.col);
      const w = grid.cols.size(c.col) * zoom;
      if (x < f.x || x + w > view.width) scroller.scrollLeft += x - f.x;
    }
    if (c.row >= grid.data.frozenRows) {
      const y = screenY(c.row);
      const h = grid.rows.size(c.row) * zoom;
      if (y < f.y || y + h > view.height) scroller.scrollTop += y - f.y;
    }
    update();
  };

  // ── the pointer ──
  const pointOf = (e: { clientX: number; clientY: number }) => {
    const r = scroller.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  };
  /** The column whose right edge is at `x`, in the column header. */
  const edgeAt = (x: number, y: number): number | null => {
    if (!grid || y > HEADER_HEIGHT * zoom || x <= HEADER_WIDTH * zoom) return null;
    for (const col of [colAt(x), colAt(x - GRIP)]) if (Math.abs(screenX(col) + grid.cols.size(col) * zoom - x) <= GRIP) return col;
    return null;
  };
  let drag: { kind: "select" | "columns" | "rows" } | { kind: "width"; col: number; from: number; width: number; now: number } | null = null;

  const setWidth = (col: number, width: number) => {
    const g = grid!;
    g.data.colSizes = [...g.data.colSizes.filter(([i]) => i !== col), [col, width] as [number, number]].sort((a, b) => a[0] - b[0]);
    g.cols = createAxis(g.data.gridCols,g.data.defaultColWidth, g.data.colSizes);
  };

  const showComment = (cell: Cell | null) => {
    const c = cell && grid?.data.comments.find((k) => k.row === cell.row && k.col === cell.col);
    comment.hidden = !c;
    if (!c || !cell) return;
    comment.replaceChildren(Object.assign(el("strong", ""), { textContent: c.author }), Object.assign(el("p", ""), { textContent: c.text }));
    comment.style.left = `${Math.max(0, Math.min(screenX(cell.col) + grid!.cols.size(cell.col) * zoom + 4, viewSize().width - comment.offsetWidth))}px`;
    comment.style.top = `${Math.max(0, Math.min(screenY(cell.row), viewSize().height - comment.offsetHeight))}px`;
  };

  /** Where a finger went down. Fingers pan and pinch, so what a finger presses waits for its tap. */
  let touched: { x: number; y: number } | null = null;

  const onDown = (e: PointerEvent) => {
    if (!grid || e.button !== 0) return;
    const { x, y } = pointOf(e);
    // The scrollbars are the browser's.
    if (x >= scroller.clientWidth || y >= scroller.clientHeight) return;
    if (e.pointerType === "touch") {
      touched = { x, y };
      return;
    }
    press(e, x, y);
    scroller.setPointerCapture?.(e.pointerId);
    e.preventDefault();
  };
  const press = (e: PointerEvent, x: number, y: number) => {
    if (!grid) return;
    scroller.focus();
    const edge = edgeAt(x, y);
    if (edge !== null) {
      const width = grid.cols.size(edge);
      drag = { kind: "width", col: edge, from: x, width, now: width };
    } else {
      const f = fixed();
      const cell = { row: rowAt(y), col: colAt(x) };
      const column = y < f.top;
      const line = x < f.left;
      if (column && line) selectAll();
      else if (column || line) {
        const kind = column ? "columns" : "rows";
        selectLines(kind, e.shiftKey ? anchor : cell, cell);
        drag = { kind };
      } else {
        select(e.shiftKey ? anchor : cell, cell);
        drag = { kind: "select" };
      }
    }
  };
  const onMove = (e: PointerEvent) => {
    if (!grid || e.pointerType === "touch") return;
    const { x, y } = pointOf(e);
    if (drag?.kind === "width") {
      drag.now = Math.max(MIN_COLUMN, drag.width + (x - drag.from) / zoom);
      setWidth(drag.col, drag.now);
      paintOver();
    } else if (drag) {
      const cell = { row: rowAt(y), col: colAt(x) };
      const moved = (drag.kind !== "columns" && cell.row !== focus.row) || (drag.kind !== "rows" && cell.col !== focus.col);
      if (!moved) return;
      if (drag.kind === "select") select(anchor, cell);
      else selectLines(drag.kind, anchor, cell);
    } else {
      scroller.style.cursor = edgeAt(x, y) === null ? "cell" : "col-resize";
      const f = fixed();
      showComment(x > f.left && y > f.top ? { row: rowAt(y), col: colAt(x) } : null);
    }
  };
  const onCancel = () => {
    drag = touched = null;
  };
  const onUp = (e: PointerEvent) => {
    if (e.pointerType === "touch") {
      const { x, y } = pointOf(e);
      const tap = touched && Math.hypot(x - touched.x, y - touched.y) <= TAP;
      touched = null;
      if (!tap) return;
      press(e, x, y);
    }
    const was = drag;
    drag = null;
    if (!grid || !was) return;
    if (was.kind === "width") {
      const sheet = current;
      void book
        .ask<"width">({ op: "width", sheet, col: was.col, width: was.now })
        .then(() => {
          hooks.onWidth(sheet);
          layout();
        })
        .catch(hooks.onError);
      return;
    }
    if (was.kind !== "select") return;
    const { x, y } = pointOf(e);
    const cell = { row: rowAt(y), col: colAt(x) };
    showComment(cell);
    if (cell.row !== anchor.row || cell.col !== anchor.col || e.shiftKey) return;
    const link = grid.data.links.find((l) => cell.row >= l.top && cell.row <= l.bottom && cell.col >= l.left && cell.col <= l.right);
    if (link) follow(link);
  };

  const follow = (link: SheetData["links"][number]) => {
    if (link.url !== undefined) {
      // What the file says: http(s) and mailto: alone are opened.
      const url = followTarget(link.url);
      if (url) window.open(url, "_blank", "noopener,noreferrer");
      return;
    }
    const to = link.location === undefined ? null : parseLocation(link.location);
    if (!to) return;
    const sheet = to.sheet === undefined ? current : book.list.sheets.findIndex((s) => s.name === to.sheet);
    if (sheet < 0) return;
    void go(sheet)
      .then((shown) => {
        if (!shown) return;
        select(to);
        reveal(to);
      })
      .catch((error: unknown) => {
        if (!destroyed) hooks.onError(error);
      });
  };

  const KEYS: Record<string, [number, number]> = { ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1] };
  const onKey = (e: KeyboardEvent) => {
    const step = KEYS[e.key];
    if (step && grid && !e.ctrlKey && !e.metaKey && !e.altKey) {
      // Over hidden rows and columns, and the rest of a merged cell.
      let { row, col } = focus;
      const merged = mergeAt(focus);
      if (merged && step[0]) row = step[0] > 0 ? merged[2] : merged[0];
      if (merged && step[1]) col = step[1] > 0 ? merged[3] : merged[1];
      do {
        row += step[0];
        col += step[1];
      } while (row >= 0 && col >= 0 && row < grid.rows.count && col < grid.cols.count && (!grid.rows.size(row) || !grid.cols.size(col)));
      const next = clamp({ row, col });
      select(e.shiftKey ? anchor : next, next);
      reveal(next);
      e.preventDefault();
    } else if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "a" && grid) {
      selectAll();
      e.preventDefault();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "c") {
      // Firefox says `copy` only when the page has something selected.
      window.getSelection()?.selectAllChildren(held);
    } else if (e.key === "Escape") comment.hidden = true;
  };
  const selectAll = () => grid && select({ row: 0, col: 0 }, { row: grid.rows.count - 1, col: grid.cols.count - 1 });
  const onCopy = (e: ClipboardEvent) => {
    // Never what `held` holds.
    e.preventDefault();
    if (copied) e.clipboardData?.setData("text/plain", copied);
  };

  /** Counts the sheets asked for: the last one is shown. */
  let wanted = 0;
  /** False when another sheet was asked for meanwhile. */
  const show = async (index: number): Promise<boolean> => {
    const mine = ++wanted;
    const data = await book.ask<"sheet">({ op: "sheet", sheet: index });
    if (destroyed || mine !== wanted) return false;
    current = index;
    grid = gridOf(data);
    anchor = focus = { row: 0, col: 0 };
    marks = { matches: [], at: -1 };
    comment.hidden = true;
    scroller.scrollLeft = scroller.scrollTop = 0;
    sheets.set({ ...sheets.get(), current: index });
    readRange();
    readSelection();
    layout();
    hooks.onSheet(index);
    return true;
  };
  const go = async (index: number): Promise<boolean> => {
    if (index !== current || !grid) return show(index);
    wanted++;
    return true;
  };

  /** Where the last zoom scrolled to, and what the browser made of it: WebKit drops the fraction, which would add up over a pinch. */
  let scrolled = { left: 0, top: 0, gotLeft: 0, gotTop: 0 };
  /** What was at `from` goes to `to`. */
  const setScale = (scale: number, from = { x: 0, y: 0 }, to = from) => {
    const next = Math.max(options.minZoom, Math.min(options.maxZoom, scale));
    const ratio = next / zoom;
    const left = ((scroller.scrollLeft === scrolled.gotLeft ? scrolled.left : scroller.scrollLeft) + from.x) * ratio - to.x;
    const top = ((scroller.scrollTop === scrolled.gotTop ? scrolled.top : scroller.scrollTop) + from.y) * ratio - to.y;
    if (next !== zoom) {
      zoom = next;
      zoomState.set({ scale: zoom, min: options.minZoom, max: options.maxZoom });
      comment.hidden = true;
      layout();
    }
    scroller.scrollLeft = left;
    scroller.scrollTop = top;
    // Only the fraction is kept: past an end, the scroll stays at the end.
    const kept = (want: number, got: number) => (Math.abs(want - got) < 1 ? want : got);
    const [gotLeft, gotTop] = [scroller.scrollLeft, scroller.scrollTop];
    scrolled = { left: kept(left, gotLeft), top: kept(top, gotTop), gotLeft, gotTop };
  };
  const onWheel = (e: WheelEvent) => {
    if (!e.ctrlKey) return;
    e.preventDefault();
    setScale(zoom * Math.exp(-e.deltaY / 500), pointOf(e));
  };

  let pinch: { mid: { x: number; y: number }; distance: number; scale: number } | null = null;
  const pair = (e: TouchEvent) => {
    const [a, b] = [e.touches[0], e.touches[1]];
    if (!a || !b) return null;
    const [p, q] = [pointOf(a), pointOf(b)];
    return { mid: { x: (p.x + q.x) / 2, y: (p.y + q.y) / 2 }, distance: Math.max(1, Math.hypot(p.x - q.x, p.y - q.y)) };
  };
  const onTouchStart = (e: TouchEvent) => {
    const two = pair(e);
    if (!two) return;
    touched = null;
    pinch = { ...two, scale: zoom };
  };
  const onTouchMove = (e: TouchEvent) => {
    const two = pair(e);
    if (!two || !pinch) return;
    if (e.cancelable) e.preventDefault();
    setScale((pinch.scale * two.distance) / pinch.distance, pinch.mid, two.mid);
    pinch.mid = two.mid;
  };
  const onTouchEnd = (e: TouchEvent) => {
    if (e.touches.length < 2) pinch = null;
  };
  // Safari's trackpad pinch, which would zoom the page. On a touch screen it comes with the touches.
  let gesture = 1;
  const onGesture = (e: Event) => {
    e.preventDefault();
    if (pinch) return;
    const g = e as MouseEvent & { scale: number };
    if (e.type === "gesturestart") gesture = zoom;
    else setScale(gesture * g.scale, pointOf(g));
  };

  scroller.addEventListener("scroll", update);
  scroller.addEventListener("pointerdown", onDown);
  scroller.addEventListener("pointermove", onMove);
  scroller.addEventListener("pointerup", onUp);
  scroller.addEventListener("pointercancel", onCancel);
  scroller.addEventListener("touchstart", onTouchStart, { passive: true });
  scroller.addEventListener("touchmove", onTouchMove, { passive: false });
  scroller.addEventListener("touchend", onTouchEnd);
  scroller.addEventListener("touchcancel", onTouchEnd);
  scroller.addEventListener("gesturestart", onGesture);
  scroller.addEventListener("gesturechange", onGesture);
  scroller.addEventListener("keydown", onKey);
  scroller.addEventListener("copy", onCopy);
  scroller.addEventListener("wheel", onWheel, { passive: false });
  const observer = typeof ResizeObserver === "function" ? new ResizeObserver(update) : null;
  observer?.observe(scroller);
  void show(book.list.active).catch(hooks.onError);

  return {
    sheets: { get: sheets.get, subscribe: sheets.subscribe, select: async (index) => void (await go(index)) },
    zoom: { get: zoomState.get, subscribe: zoomState.subscribe, setScale: (scale) => setScale(scale), fit: () => setScale(1) },
    viewport: { get: viewport.get, subscribe: viewport.subscribe },
    current: () => current,
    data: () => grid?.data ?? null,
    select,
    selection,
    mark(matches, at) {
      marks = { matches, at };
      paintOver();
    },
    reveal,
    resize: update,
    destroy() {
      destroyed = true;
      cancelAnimationFrame(frame);
      observer?.disconnect();
      release(cells);
      release(over);
      root.remove();
    },
  };
}

/** A region of a sheet's used area, for `controllers.pictures`; around that area is the background. */
export function sheetPicture(book: Workbook, sheet: number, data: SheetData, plan: RectPlan): Promise<ImageBitmap> {
  const { cols, rows } = gridOf(data);
  return pictureOf([cols.offset(data.cols), rows.offset(data.rows)], (r) => book.ask<"draw">({ op: "draw", sheet, ...r }), plan);
}

/** A region of a printed page of a sheet. */
export function printedPicture(book: Workbook, sheet: number, page: number, size: readonly [number, number], plan: RectPlan): Promise<ImageBitmap> {
  return pictureOf(size, (r) => book.ask<"page">({ op: "page", sheet, page, ...r }), plan);
}

async function pictureOf(
  [across, down]: readonly [number, number],
  draw: (region: { scale: number; x: number; y: number; width: number; height: number }) => Promise<Drawn>,
  { region, width, height, background }: RectPlan,
): Promise<ImageBitmap> {
  const scale = width / (region.width * across);
  // In the picture's pixels: where it starts on the sheet, and what of it is the used area.
  const x = region.x * across * scale;
  const y = region.y * down * scale;
  const left = Math.max(0, Math.round(-x));
  const top = Math.max(0, Math.round(-y));
  const w = Math.min(width, Math.round(across * scale - x)) - left;
  const h = Math.min(height, Math.round(down * scale - y)) - top;
  const { canvas, ctx } = createCanvas(width, height);
  ctx.fillStyle = background;
  ctx.fillRect(0, 0, width, height);
  if (w > 0 && h > 0) {
    const drawn = await draw({ scale, x: x + left, y: y + top, width: w, height: h });
    ctx.putImageData(new ImageData(new Uint8ClampedArray(drawn.image), w, h), left, top);
  }
  return bitmapOf(canvas);
}
