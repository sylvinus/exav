/** The rasteriser on exav's engine, which draws in a worker a document. */
import { createRasterizer, type PdfRasterizer, type RasterizerConfig } from "../rasterizer.js";
import { createPdfEngine } from "./open.js";
import type { PdfFonts } from "./fonts.js";

export function createExavRasterizer({ fonts, ...config }: RasterizerConfig & { fonts?: PdfFonts } = {}): PdfRasterizer {
  return createRasterizer({ createEngine: (engine) => createPdfEngine({ ...engine, fonts }) }, config);
}
