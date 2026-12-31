import { createWorkerHost } from "../core/worker-host.js";
import type { Invoice } from "./types.js";

export interface Request {
  bytes: Uint8Array;
  maxBytes: number;
  maxMemoryBytes: number;
}

export interface Reply {
  json: string;
  /** What a signed envelope holds. */
  content?: Uint8Array;
}

export const invoiceWorker = (): Worker => new Worker(new URL("./invoice.worker.js", import.meta.url), { type: "module" });

/**
 * The invoice reader (`exav_viewer_invoice.wasm`) in a worker of its own for
 * one file, gone once the file is read. `signal` stops it at once. `timeoutMs`
 * 0: no deadline. `bytes` is handed over to the worker.
 */
export async function readInvoice(request: Request, timeoutMs: number, signal: AbortSignal): Promise<{ data: Invoice; content?: Uint8Array }> {
  const host = createWorkerHost<Request, Reply>(invoiceWorker);
  const stop = () => host.destroy();
  signal.addEventListener("abort", stop, { once: true });
  try {
    const reply = await host.call(request, [request.bytes.buffer], timeoutMs);
    return { data: JSON.parse(reply.json) as Invoice, content: reply.content };
  } finally {
    signal.removeEventListener("abort", stop);
    host.destroy();
  }
}
