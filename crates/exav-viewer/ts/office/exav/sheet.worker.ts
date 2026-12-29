// The worker of one workbook.
import init, * as office from "../../../wasm/exav_viewer_office_xlsx.js";

import { serve } from "../../core/worker-host.js";
import { deviceGlyphs } from "./device-fonts.js";
import type { SheetAnswers, SheetRequest } from "./sheet-protocol.js";

/** The one Excel encrypts with on its own, tried without asking. */
const EXCEL_DEFAULT = "VelvetSweatshop";

let loading: Promise<unknown> | undefined;
let data: Uint8Array | null = null;

function open(password: string | undefined): SheetAnswers["open"] {
  try {
    const needs = office.open(data!, password);
    data = null;
    return { needs };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message !== "password" && message !== "wrong-password") throw error;
    if (password === undefined) return open(EXCEL_DEFAULT);
    return { password: password === EXCEL_DEFAULT ? "password" : message };
  }
}

async function handle(r: SheetRequest): Promise<{ value: SheetAnswers[SheetRequest["op"]]; transfer?: Transferable[] }> {
  await (loading ??= init());
  switch (r.op) {
    case "open": {
      if (r.data) {
        const [regular, bold, italic, boldItalic, sheet] = r.office.fallback.map((b) => new Uint8Array(b));
        office.setFallback(regular!, bold!, italic!, boldItalic!, sheet!);
        office.setLimits(...(r.office.limits as [number, number, number, number, number, number]));
        data = new Uint8Array(r.data);
      }
      return { value: open(r.password) };
    }
    case "fonts": {
      for (const f of r.fonts) {
        try {
          office.addFont(f.family, f.bold, f.italic, new Uint8Array(f.data));
        } catch (error) {
          if (error instanceof WebAssembly.RuntimeError || error instanceof RangeError) throw error;
          console.warn("office: a font was not taken", f.family, error);
        }
      }
      deviceGlyphs(office);
      return { value: JSON.parse(office.layout()) as SheetAnswers["fonts"] };
    }
    case "sheet":
      return { value: JSON.parse(office.sheet(r.sheet)) as SheetAnswers["sheet"] };
    case "width":
      office.setColumnWidth(r.sheet, r.col, r.width);
      return { value: null };
    case "pages":
      return { value: JSON.parse(office.printPages(r.sheet, r.file, r.date, r.time)) as SheetAnswers["pages"] };
    case "draw":
    case "page": {
      const tile = r.op === "page" ? office.drawPage(r.sheet, r.page, r.scale, r.x, r.y, r.width, r.height) : office.draw(r.sheet, r.scale, r.x, r.y, r.width, r.height, 0xffffffff);
      try {
        const gaps = tile.gaps;
        const image = tile.takeRgba().buffer as ArrayBuffer;
        return { value: { image, gaps }, transfer: [image] };
      } finally {
        tile.free();
      }
    }
    case "cells":
      return { value: office.cells(r.sheet, r.top, r.left, r.bottom, r.right) };
    case "content":
      return { value: JSON.parse(office.content(r.sheet, r.row, r.col)) as SheetAnswers["content"] };
    case "find":
      return { value: JSON.parse(office.find(r.sheet, r.query, r.max)) as SheetAnswers["find"] };
  }
}

serve<SheetRequest, SheetAnswers[SheetRequest["op"]]>(handle);
