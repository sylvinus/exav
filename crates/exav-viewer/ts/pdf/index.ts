/**
 * `@exav/viewer/pdf`: PDF on the package's own WebAssembly module.
 *
 * Also exports the off-main-thread rasteriser for hosts that draw pages
 * themselves (thumbnails, sheets kept for offline use, a `DetailSource` for
 * an image of a page).
 */
import { MATCHERS } from "../core/formats.js";
import type { BuiltinPlugin } from "../core/types.js";
import type { PdfFonts } from "./exav/fonts.js";
import { loadEngine } from "./load.js";

export type { PdfFonts };

export interface PdfOptions {
  /**
   * The fonts drawn with when a PDF names one it does not hold. The Latin ones
   * come with this package; `url` adds the `@exav/fonts` and
   * `@exav/fonts-cjk` packages as you serve them. A character none of them has
   * is drawn with the device's own font.
   */
  fonts?: PdfFonts;
  /** Zoom range, as multiples of the page fitted to the width. Defaults 0.25 and 6. */
  minZoom?: number;
  maxZoom?: number;
  /**
   * What a mouse drag does on a page larger than the viewer: "pan" (the
   * default) moves the page, as a hand does, "select" selects text. The user
   * can switch (the `drag` controller, and the default UI's toggle). On a
   * page that fits, a drag always selects.
   */
  drag?: "pan" | "select";
  /** Pages drawn ahead of the viewport, as a share of its height. Default "100%". */
  prerenderMargin?: string;
  /** Device pixels for one page's own bitmap. Default 8_388_608 (half iOS's canvas cap). */
  pageMaxPixels?: number;
  /** Device pixels for the sharp copy of what is on screen. Default 16_000_000. */
  detailMaxPixels?: number;
  /** Outline read at most this deep and this long. Defaults 3 and 200. */
  outlineMaxDepth?: number;
  outlineMaxEntries?: number;
  /**
   * Most matches the find (`controllers.find`) looks for; past them it stops
   * reading and says there are more. Default 10,000; 0 looks for all.
   */
  maxFindHits?: number;
  /**
   * The file's comments (sticky notes and the text of highlights and other
   * markups) are opened on the pages and listed (`controllers.comments`).
   * Default true; false shows none of it.
   */
  comments?: boolean;
  /**
   * Most comments and replies listed (past them the list says so), and most
   * comment controls on a page. Default 10,000; 0 lists all.
   */
  maxComments?: number;
  /**
   * The files inside the document are listed in the side panel
   * (`controllers.attachments`), to be shown or saved. Nothing is opened by
   * itself. Default true; false shows none of it.
   */
  attachments?: boolean;
  /** Most files listed (past them the list says so). Default 1,000; 0 lists all. */
  maxAttachments?: number;
  /** Most bytes of one file that is shown or saved. Default 512 MiB; 0: any. */
  maxAttachmentBytes?: number;
  /**
   * Most memory, per document, for decoded pictures kept so that a zoom does
   * not decode them again; those of pages that leave the screen are dropped.
   * Default 512 MiB; 0 keeps none.
   */
  maxKeptPictureBytes?: number;
}

export function pdf(options: PdfOptions = {}): BuiltinPlugin<PdfOptions> {
  return {
    id: "pdf",
    match: MATCHERS.pdf,
    capabilities: [
      "pages",
      "zoom",
      "drag",
      "outline",
      "pictures",
      "viewport",
      "highlights",
      "find",
      "layers",
      ...(options.comments !== false ? (["comments"] as const) : []),
      ...(options.attachments !== false ? (["attachments"] as const) : []),
    ],
    options,
    load: () => import("./renderer.js").then((m) => m.renderer),
    prefetch: async () => (await loadEngine()).prefetch(options.fonts),
  };
}

export {
  renderDpr,
  type LoadedPdf,
  type PdfEngine,
  type PdfOutlineEntry,
  type PageRegion,
  type PageArea,
  type PdfLink,
  type PdfDestination,
  type PdfSource,
  type PdfPriority,
} from "./engine.js";
export { createExavRasterizer as createPdfRasterizer } from "./exav/rasterizer.js";
export type { PdfRasterizer } from "./rasterizer.js";
