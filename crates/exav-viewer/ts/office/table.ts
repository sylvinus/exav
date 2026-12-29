/**
 * A CSV or TSV as a one-sheet XLSX, every field a text cell, which the
 * spreadsheet engine opens. exav-render reads the table (encoding and
 * separator off the bytes) and writes the XLSX, in exav_viewer_table.wasm.
 */
import { SheetConversionError } from "./sheets.js";
import { convertTable } from "./table-engine.js";

/**
 * For the input, and the text, cells and XLSX exav-render counts, in a module
 * that may grow to 256 MiB.
 */
const MAX_MEMORY = 64 << 20;

/**
 * The XLSX of the delimited text `bytes`, of at most `maxCells` fields, empty
 * ones included. Rejects with a `SheetConversionError` ("csv"): "not-format"
 * for what is not text, "too-large" past the limits, "timeout" or "crashed".
 */
export async function xlsxOfTable(bytes: Uint8Array, maxCells: number, options: { signal?: AbortSignal; timeoutMs?: number } = {}): Promise<ArrayBuffer> {
  try {
    return await convertTable(bytes, { maxCells, maxMemory: MAX_MEMORY }, options);
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new SheetConversionError("csv", error);
  }
}
