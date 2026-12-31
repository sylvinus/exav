/**
 * XLS, ODS, FODS, Numbers, and the text formats Excel opens from a .xls
 * file (XML Spreadsheet 2003, HTML tables, SYLK), converted to XLSX by
 * exav-render's `sheets` (exav_viewer_sheets.wasm), in a worker of its own for
 * this one file, terminated when it is done: a wasm instance's memory never
 * shrinks.
 */
import { createWorkerHost, type WorkerHost } from "../core/worker-host.js";
import { officeFormat } from "./zip.js";

/** What the converter reads: "xml" is Excel's XML Spreadsheet 2003, "slk" SYLK. */
export type SheetFormat = "xls" | "ods" | "fods" | "numbers" | "xml" | "html" | "slk";

export interface SheetRequest {
  bytes: ArrayBuffer;
  format: SheetFormat;
  maxCells: number;
  maxMemory: number;
}

export interface SheetResult {
  xlsx: ArrayBuffer;
  warnings: string;
}

/**
 * Why a conversion failed: the converter's error kinds, "timeout" when it
 * did not answer in time, "crashed" when its module trapped.
 */
export type SheetErrorKind = "not-format" | "encrypted" | "unsupported" | "too-large" | "malformed" | "timeout" | "crashed";

const KINDS: readonly string[] = ["not-format", "encrypted", "unsupported", "too-large", "malformed"];

/**
 * A spreadsheet exav-render's `sheets` recognised and could not convert, or
 * a CSV or TSV ("csv") its reader could not read.
 */
export class SheetConversionError extends Error {
  readonly kind: SheetErrorKind;
  constructor(
    readonly format: SheetFormat | "csv",
    cause: unknown,
  ) {
    const reason = cause instanceof Error ? cause.message : String(cause);
    const kind: SheetErrorKind = KINDS.includes(reason) ? (reason as SheetErrorKind) : /^no answer within/.test(reason) ? "timeout" : "crashed";
    super(`the ${format} file could not be converted: ${kind}`, { cause });
    this.name = "SheetConversionError";
    this.kind = kind;
  }
}

/** Cells and memory a conversion may take: the converter's defaults. */
export const SHEET_LIMITS = { maxCells: 4_000_000, maxMemory: 1 << 30 };

/** The module may grow to 2 GiB; the converter's own count leaves room for the file and the output. */
const MAX_MEMORY = 1.5 * 2 ** 30;

/**
 * What the bytes are: a spreadsheet the converter reads, an XLSX shown as
 * it is, or `null` for anything else (left to the external converter, which
 * may read more: CSV, DIF, dBase and the like saved as .xls). Told by
 * exav-render's `sheets::detect`, in the sniff module.
 */
export async function sniffSheet(bytes: Uint8Array, signal?: AbortSignal): Promise<SheetFormat | "xlsx" | null> {
  return (await officeFormat("sheets", bytes, signal)) as SheetFormat | "xlsx" | null;
}

export const sheetsWorker = (): Worker => new Worker(new URL("./sheets.worker.js", import.meta.url), { type: "module" });

/** Converts in a worker; `signal` (the session's) stops it at once. */
export async function convertSheet(
  bytes: Uint8Array,
  format: SheetFormat,
  options: { signal?: AbortSignal; timeoutMs?: number; maxMemory?: number } = {},
): Promise<SheetResult> {
  const host: WorkerHost<SheetRequest, SheetResult> = createWorkerHost(sheetsWorker);
  const stop = () => host.destroy();
  options.signal?.addEventListener("abort", stop, { once: true });
  try {
    // A copy: the caller keeps its bytes.
    const copy = bytes.slice().buffer as ArrayBuffer;
    const maxMemory = Math.min(options.maxMemory ?? SHEET_LIMITS.maxMemory, MAX_MEMORY);
    return await host.call({ bytes: copy, format, maxCells: SHEET_LIMITS.maxCells, maxMemory }, [copy], options.timeoutMs ?? 120_000);
  } finally {
    options.signal?.removeEventListener("abort", stop);
    host.destroy();
  }
}
