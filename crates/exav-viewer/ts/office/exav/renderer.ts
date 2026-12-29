/** `docx()`, `xlsx()`, `pptx()` and `csv()` drawn by exav's engine. */
import type { Renderer } from "../../core/types.js";
import { pagesRenderer } from "../../pdf/renderer.js";
import { isZip, zipDirectory } from "../zip.js";
import { documentBytes } from "./document-size.js";
import { createOfficeEngine, createWordWorker } from "./engine.js";
import type { OfficeViewOptions } from "./options.js";
import { sheetRenderer } from "./sheet-renderer.js";
import { slidesRenderer } from "./slides-renderer.js";

/** A Word file of at least this many bytes of `word/document.xml` shows its first pages first. */
export const EARLY_DOCUMENT_BYTES = 64 << 10;

/** `early`: whether this file is worth it, from its ZIP directory. */
export const wordRenderer = (early: boolean): Renderer<OfficeViewOptions> =>
  pagesRenderer<OfficeViewOptions>((ctx) => createOfficeEngine(createWordWorker, ctx.options, early), "office");

const wordBySize: Renderer<OfficeViewOptions> = {
  async mount(host, ctx) {
    const size = await documentBytes(await ctx.source.bytes(), ctx.signal);
    return wordRenderer(size >= EARLY_DOCUMENT_BYTES).mount(host, ctx);
  },
};

/**
 * `inner`, a file it fails on being `damaged` when it is a ZIP without a
 * directory. The whole file is at hand here: the viewer's own diagnosis reads
 * only the end of it, not enough to tell this of a large one.
 */
export const sayingDamaged = (inner: Renderer<OfficeViewOptions>): Renderer<OfficeViewOptions> => ({
  async mount(host, ctx) {
    try {
      return await inner.mount(host, ctx);
    } catch (cause) {
      if (ctx.signal.aborted) throw cause;
      const bytes = await ctx.source.bytes();
      // A reader that fails says nothing of the file.
      const cut = isZip(bytes) && (await zipDirectory(bytes, ctx.signal).then((d) => d === null, () => false));
      if (!cut || ctx.signal.aborted) throw cause;
      host.replaceChildren();
      ctx.status({ phase: "error", error: { code: "damaged", cause } });
      return { controllers: {}, resize: () => {}, destroy: () => {} };
    }
  },
});

export function rendererFor(kind: "docx" | "xlsx" | "pptx" | "csv"): Renderer<OfficeViewOptions> {
  if (kind === "csv") return sheetRenderer(true);
  return sayingDamaged(kind === "pptx" ? slidesRenderer : kind === "xlsx" ? sheetRenderer(false) : wordBySize);
}
