// The invoice module (exav_viewer_invoice.wasm): exav-render's reader of
// electronic invoices. The page gets back finished data.
import init, { invoiceContent, parseInvoice } from "../../wasm/exav_viewer_invoice.js";

import { serve } from "../core/worker-host.js";
import type { Reply, Request } from "./engine.js";

serve<Request, Reply>(init, async ({ bytes, maxBytes, maxMemoryBytes }) => {
  const json = parseInvoice(bytes, maxBytes, maxMemoryBytes);
  const content = invoiceContent(bytes);
  return { value: { json, content }, transfer: content ? [content.buffer as ArrayBuffer] : [] };
});
