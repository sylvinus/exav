/**
 * `@exav/viewer/invoice`: electronic invoices as a readable page. OASIS UBL 2
 * `Invoice`, `CreditNote`, `SelfBilledInvoice`, `SelfBilledCreditNote` and
 * `FreightInvoice`, UN/CEFACT Cross Industry Invoice (XRechnung, Factur-X),
 * ZUGFeRD 1.0 and the Italian FatturaPA, told by the root element and its
 * namespace, not by the name. Read in WebAssembly in a worker
 * (`exav_viewer_invoice.wasm`, loaded when an invoice is opened).
 *
 * Every value is the file's own text: nothing is computed or rounded, and
 * whether the totals add up is not checked. Elements that hold text and are
 * not on the page are counted and named, and the XML is one click away.
 * Files packed in the invoice can be opened and saved.
 */
import { MATCHERS } from "../core/formats.js";
import type { BuiltinPlugin } from "../core/types.js";

export interface InvoiceOptions {
  /**
   * Largest file read as an invoice, in bytes; a larger one is shown as its
   * XML. 0: no limit. Default 32 MiB.
   */
  maxBytes?: number;
  /** Most memory the XML tree may take, in bytes. 0: no limit. Default 512 MiB. */
  maxMemoryBytes?: number;
  /** Time the reader may take, in milliseconds. 0: no limit. Default 30,000. */
  timeoutMs?: number;
  /** A Save button on each file packed in the invoice, beside Open. Default true. */
  save?: boolean;
}

export const invoice = (options: InvoiceOptions = {}): BuiltinPlugin<InvoiceOptions> => ({
  id: "invoice",
  match: MATCHERS.invoice,
  capabilities: [],
  options,
  load: () => import("./renderer.js").then((m) => m.renderer),
  prefetch: () => import("./renderer.js").then((m) => m.prefetch()),
});
