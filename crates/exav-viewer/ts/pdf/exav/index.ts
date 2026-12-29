/** What `choose.ts` takes from exav's engine. */
import { createExavWorker } from "./open.js";
import { packagedUrls, type PdfFonts } from "./fonts.js";
import type { FromWorker } from "./protocol.js";
import { unsupported } from "./support.js";

export { createPdfEngine } from "./open.js";

/** A worker started and stopped again, so that its script and module are fetched. */
function fetchWorker(): Promise<void> {
  return new Promise((resolve, reject) => {
    const worker = createExavWorker();
    const end = (error?: Error) => {
      worker.terminate();
      if (error) reject(error);
      else resolve();
    };
    worker.onmessage = (event: MessageEvent<FromWorker>) => {
      if (event.data.type === "loaded") end();
      else if (event.data.type === "unavailable") end(new Error(event.data.message));
    };
    worker.onerror = () => end(new Error("the PDF worker did not load"));
  });
}

/**
 * Fetches the worker and its module, and names the Latin fonts, the standard
 * ones and the CMaps, none of them under `assetBase`. Not the `@exav/fonts` package (`fonts.url`).
 */
export async function prefetch(_assetBase: string, fonts?: PdfFonts): Promise<string[]> {
  // Where the engine cannot run, nothing of it is of use.
  if (unsupported()) return [];
  await fetchWorker();
  return packagedUrls(fonts);
}
