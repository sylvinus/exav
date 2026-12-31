/** The PDF engine's chunk (`../load.ts`). */
import { fetchNeeds } from "../../core/prefetch.js";
import { packagedUrls, type PdfFonts } from "./fonts.js";
import { createExavWorker } from "./open.js";

export { createPdfEngine } from "./open.js";

/** The worker, the Latin fonts, the standard ones and the CMaps. Not the font packages (`fonts.url`). */
export const prefetch = (fonts?: PdfFonts) => fetchNeeds({ workers: [createExavWorker], urls: packagedUrls(fonts) });
