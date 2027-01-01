/** The device's own fonts, for the characters no font file has: drawn in the worker and handed to the module. */
import { createGlyphDrawer, giveGlyphs } from "../../pdf/exav/glyphs.js";
import type { OfficeCommon } from "./module.js";

/** To call once the fonts are given, before the layout: the glyphs' widths move lines. */
export function deviceGlyphs(office: OfficeCommon): void {
  const glyphs = office.missingGlyphs();
  if (!glyphs.length) return;
  try {
    if (giveGlyphs(office, glyphs, createGlyphDrawer())) office.useGlyphs();
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError) throw error;
    // The characters stay boxes.
    console.warn("office: could not draw glyphs with the device's fonts", error);
  }
}
