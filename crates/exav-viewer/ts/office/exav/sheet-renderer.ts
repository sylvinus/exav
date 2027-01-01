/** A workbook, or a CSV or TSV made into one. */
import { onGround, planRect, RasterError } from "../../core/pictures.js";
import { createPictures } from "../../core/raster.js";
import { writable } from "../../core/store.js";
import type { FindController, FindState, RenderContext, Renderer, Warning } from "../../core/types.js";
import { xlsxOfTable } from "../table.js";
import { DEFAULT_MAX_SHEET_CELLS, type OfficeViewOptions } from "./options.js";
import { askPassword } from "./password.js";
import { createSheetView, printedPicture, sheetPicture } from "./sheet-view.js";
import { warningsOf } from "../../pdf/exav/protocol.js";
import type { SheetData } from "./sheet-protocol.js";
import { openWorkbook } from "./workbook.js";

const DEFAULT_MAX_FIND_HITS = 10_000;

export function sheetRenderer(csv: boolean): Renderer<OfficeViewOptions> {
  return {
    async mount(host: HTMLElement, ctx: RenderContext<OfficeViewOptions>) {
      ctx.status({ phase: "loading" });
      const o = ctx.options;
      const data = csv ? new Uint8Array(await xlsxOfTable(await ctx.source.bytes(), o.maxSheetCells === 0 ? Infinity : (o.maxSheetCells ?? DEFAULT_MAX_SHEET_CELLS), { signal: ctx.signal, timeoutMs: o.timeoutMs })) : (await ctx.source.bytes()).slice();
      const book = await openWorkbook(data, o, ctx.signal, askPassword(ctx));
      /** The sheets something could not be shown of, by the warning that says it. */
      const short = new Map<string, Set<number>>();
      const warnings = writable<readonly Warning[]>([]);
      const warn = (gaps: string, sheet: number) => {
        const before = [...short.values()].reduce((n, sheets) => n + sheets.size, 0);
        for (const key of warningsOf(gaps)) short.set(key, (short.get(key) ?? new Set()).add(sheet));
        const now = [...short].map(([key, sheets]) => ({ key, count: sheets.size }));
        if (now.reduce((n, w) => n + w.count, 0) > before) warnings.set(now);
      };
      warn(book.list.gaps.join("\n"), 0);
      const fail = (error: unknown) => {
        if (ctx.signal.aborted) return;
        console.warn("office: the spreadsheet could not be drawn", error);
        ctx.status({ phase: "error", error: { code: "office", cause: error } });
      };
      const view = createSheetView(
        host,
        book,
        { name: ctx.file.name, minZoom: o.minZoom ?? 0.25, maxZoom: o.maxZoom ?? 4 },
        {
          onError: fail,
          onGaps: warn,
          onSheet: () => find.restart(),
          onWidth: (sheet) => sheetData.delete(sheet + 1),
        },
      );

      const find = createSheetFind(o.maxFindHits ?? DEFAULT_MAX_FIND_HITS);
      function createSheetFind(max: number) {
        const store = writable<FindState>({ query: "", count: 0, current: -1, capped: false, searching: false });
        let matches: [number, number][] = [];
        let asked = 0;
        const show = (current: number) => {
          view.mark(matches, current);
          if (current >= 0) view.reveal({ row: matches[current]![0], col: matches[current]![1] });
          store.update((s) => ({ ...s, count: matches.length, current, searching: false }));
        };
        const search = (query: string) => {
          const mine = ++asked;
          matches = [];
          view.mark(matches, -1);
          store.set({ query, count: 0, current: -1, capped: false, searching: !!query });
          if (!query) return;
          void book.ask<"find">({ op: "find", sheet: view.current(), query, max }).then(
            (found) => {
              if (mine !== asked) return;
              matches = found.matches;
              store.update((s) => ({ ...s, capped: found.capped }));
              show(matches.length ? 0 : -1);
            },
            (error) => {
              console.warn("office: the sheet could not be searched", error);
              if (mine === asked) store.update((s) => ({ ...s, searching: false }));
            },
          );
        };
        const step = (by: number) => {
          if (matches.length) show((store.get().current + by + matches.length) % matches.length);
        };
        const controller: FindController = { get: store.get, subscribe: store.subscribe, setQuery: search, next: () => step(1), prev: () => step(-1) };
        return { controller, restart: () => search(store.get().query) };
      }

      const sheetData = new Map<number, Promise<SheetData>>();
      /** The sheet `forPrint` split in pages. */
      let paper: { sheet: number; pages: [number, number][] } | null = null;
      const { controller: pictures, state: drawn } = createPictures({
        count: book.list.sheets.length,
        space: "page",
        async raster(page, options) {
          if (options.use === "print" && paper) {
            const { sheet, pages } = paper;
            const size = pages[page - 1];
            if (!size) throw new RasterError("invalid", `no page ${page}`);
            const plan = onGround(planRect(options, { x: 0, y: 0, width: 1, height: 1 }, { x: size[0], y: size[1] }, null));
            const bitmap = await printedPicture(book, sheet, page - 1, size, plan);
            return { bitmap, width: plan.width, height: plan.height, page, space: "page", region: plan.region };
          }
          let read = sheetData.get(page);
          if (!read) sheetData.set(page, (read = book.ask<"sheet">({ op: "sheet", sheet: page - 1 })));
          const data = await read;
          const sum = (count: number, size: number, sizes: [number, number][]) => sizes.reduce((n, [i, s]) => (i < count ? n + s - size : n), count * size);
          const unit = { x: sum(data.cols, data.defaultColWidth, data.colSizes), y: sum(data.rows, data.defaultRowHeight, data.rowSizes) };
          const here = view.viewport.get();
          const plan = onGround(planRect(options, { x: 0, y: 0, width: 1, height: 1 }, unit, here?.page === page ? (here.region as never) : null));
          const bitmap = await sheetPicture(book, page - 1, data, plan);
          return { bitmap, width: plan.width, height: plan.height, page, space: "page", region: plan.region };
        },
      });
      pictures.forPrint = async () => {
        const sheet = view.current();
        const now = new Date();
        const fields = { file: ctx.file.name, date: now.toLocaleDateString(), time: now.toLocaleTimeString([], { timeStyle: "short" }) };
        paper = { sheet, pages: await book.ask<"pages">({ op: "pages", sheet, ...fields }) };
        drawn.update((s) => ({ ...s, printed: paper!.pages }));
      };

      ctx.status({ phase: "ready" });
      return {
        controllers: { sheets: view.sheets, zoom: view.zoom, viewport: view.viewport, pictures, find: find.controller, warnings },
        resize: view.resize,
        destroy() {
          view.destroy();
          book.destroy();
        },
      };
    },
  };
}
