/** How a page of known size is cut up to be drawn for paper. No DOM. */
import { MAX_PICTURE_EDGE } from "./pictures.js";

/** The most pixels of one strip: iOS Safari keeps no canvas over 16,777,216. */
export const STRIP_PIXELS = 16_000_000;

export const DEFAULT_DPI = 300;
/** An A0 page at 300 dpi. */
export const DEFAULT_MAX_PAGE_PIXELS = 140_000_000;

export interface Strip {
  /** Its top in the picture of the whole page, in px. */
  y: number;
  height: number;
}

export interface PrintPlan {
  /** Pixels a point. */
  scale: number;
  /** The whole page's, in px. */
  width: number;
  height: number;
  strips: Strip[];
}

/**
 * A page of `width` by `height` points at `dpi`, fewer where the page would be
 * past `maxPagePixels` (0: no limit) or too wide for a picture.
 */
export function planPrint(width: number, height: number, dpi: number = DEFAULT_DPI, maxPagePixels: number = DEFAULT_MAX_PAGE_PIXELS): PrintPlan {
  let scale = dpi / 72;
  if (maxPagePixels > 0) scale = Math.min(scale, Math.sqrt(maxPagePixels / (width * height)));
  scale = Math.min(scale, MAX_PICTURE_EDGE / width);
  const w = Math.max(1, Math.round(width * scale));
  const h = Math.max(1, Math.round(height * scale));
  const most = Math.min(MAX_PICTURE_EDGE, Math.max(1, Math.floor(STRIP_PIXELS / w)));
  const strips: Strip[] = [];
  for (let y = 0; y < h; y += most) strips.push({ y, height: Math.min(most, h - y) });
  return { scale, width: w, height: h, strips };
}
