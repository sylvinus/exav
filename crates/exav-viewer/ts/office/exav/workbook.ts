/** A workbook open in its worker: what the sheet view asks of it. */
import { createWorkerHost } from "../../core/worker-host.js";
import type { AskPassword } from "../../pdf/engine.js";
import { createFontStore } from "../../pdf/exav/fonts.js";
import { fallbackFaces, officeFonts } from "./fonts.js";
import { DEFAULT_TIMEOUT_MS, moduleLimits, type OfficeViewOptions } from "./options.js";
import type { SheetAnswers, SheetList, SheetRequest } from "./sheet-protocol.js";

export function createSheetWorker(): Worker {
  return new Worker(new URL("./sheet.worker.js", import.meta.url), { type: "module" });
}

export interface Workbook {
  list: SheetList;
  ask<Op extends SheetRequest["op"]>(request: Extract<SheetRequest, { op: Op }>): Promise<SheetAnswers[Op]>;
  destroy(): void;
}

/**
 * Opens `data`, which is detached. A worker that does not answer in time is
 * stopped, and the workbook with it: what is asked after that fails.
 */
export async function openWorkbook(data: Uint8Array, options: OfficeViewOptions, signal: AbortSignal, password: AskPassword, start: () => Worker = createSheetWorker): Promise<Workbook> {
  const fonts = createFontStore(options.fonts);
  const office = { fallback: await fallbackFaces(fonts), limits: moduleLimits(options) };
  let lost = false;
  const host = createWorkerHost<SheetRequest, unknown>(() => {
    // A second worker would not have the workbook.
    if (lost) throw new Error("the spreadsheet engine stopped");
    lost = true;
    return start();
  });
  const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const ask = <Op extends SheetRequest["op"]>(request: Extract<SheetRequest, { op: Op }>, transfer: Transferable[] = []) => host.call(request, transfer, timeout) as Promise<SheetAnswers[Op]>;
  const abort = () => host.destroy();
  signal.addEventListener("abort", abort, { once: true });
  try {
    signal.throwIfAborted();
    const whole = data.byteOffset === 0 && data.byteLength === data.buffer.byteLength ? (data.buffer as ArrayBuffer) : (data.slice().buffer as ArrayBuffer);
    let opened = await ask<"open">({ op: "open", data: whole, office }, [whole]);
    while ("password" in opened) {
      const given = await password(opened.password === "wrong-password");
      opened = await ask<"open">({ op: "open", password: given, office });
    }
    const list = await ask<"fonts">({ op: "fonts", fonts: await officeFonts(fonts, opened.needs) });
    return { list, ask: (request) => ask(request), destroy: abort };
  } catch (error) {
    host.destroy();
    throw error;
  }
}
