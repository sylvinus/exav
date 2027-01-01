// The invoice module as the tests run it: the wasm module in this process,
// where the page has it in a worker (jsdom has none).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import init, { invoiceContent, parseInvoice } from "../../wasm/exav_viewer_invoice.js";
import type { Request } from "../invoice/engine.js";
import type { Invoice } from "../invoice/types.js";

const wasm = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "wasm", "exav_viewer_invoice_bg.wasm");
let ready: Promise<unknown> | null = null;

/** What a signed envelope holds, once `parse` has loaded the module. */
export const content = (bytes: Uint8Array) => invoiceContent(bytes);

export async function parse({ bytes, maxBytes, maxMemoryBytes }: Request): Promise<Invoice> {
  ready ??= init({ module_or_path: fs.readFileSync(wasm) });
  await ready;
  return JSON.parse(parseInvoice(bytes, maxBytes, maxMemoryBytes)) as Invoice;
}
