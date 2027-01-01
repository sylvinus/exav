/**
 * Printing what a session shows, from its pages drawn as pictures: the
 * sandboxed frame cannot open the print dialog, and a format the browser
 * does not draw (TIFF, JPEG 2000, a PDF in most of them) cannot be printed
 * from its URL.
 */
import { planPrint } from "./print-plan.js";
import type { PicturesController } from "./types.js";

export interface PrintOptions {
  /** Longest side of each page, in px, for pages with no paper size. Default 2480 (A4 at 300 dpi). */
  longEdge?: number;
  /** Dots an inch of the pages whose paper size is known. Default 300. */
  dpi?: number;
  /**
   * Most pixels of one such page: a larger one is drawn at fewer dots an inch.
   * Default 140,000,000 (A0 at 300 dpi); 0: no limit.
   */
  maxPagePixels?: number;
  /** The pages to print, 1-based. Default all of them. */
  pages?: readonly number[];
  /** Stops drawing the pages; nothing is printed. */
  signal?: AbortSignal;
  /** Each page drawn, for a progress bar. */
  onProgress?: (done: number, total: number) => void;
}

/** As PNG; null when it cannot be read back (an image shown from another origin without CORS). */
function toBlob(bitmap: ImageBitmap): Promise<Blob | null> {
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  canvas.getContext("2d")?.drawImage(bitmap, 0, 0);
  return new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"))
    .catch(() => null)
    .finally(() => {
      canvas.width = 0;
      canvas.height = 0;
    });
}

/** One picture of a printed page, and where it lies on the paper in points. */
interface Sheet {
  url: string;
  top: number;
  height: number;
}

/** A page to print: its pictures and, where known, its paper's size in points. */
interface Printed {
  sheets: Sheet[];
  paper?: readonly [number, number];
}

/** A page of known size, drawn for paper in strips. Null when a strip cannot be drawn. */
async function paperPage(pictures: PicturesController, page: number, paper: readonly [number, number], options: PrintOptions): Promise<Printed | null> {
  const [width, height] = paper;
  const plan = planPrint(width, height, options.dpi, options.maxPagePixels);
  const sheets: Sheet[] = [];
  const drop = () => {
    for (const s of sheets) URL.revokeObjectURL(s.url);
    return null;
  };
  for (const strip of plan.strips) {
    let blob: Blob | null = null;
    try {
      const { bitmap } = await pictures.raster(page, {
        width: plan.width,
        height: strip.height,
        // Of the picture's shape exactly, so that the strips meet.
        region: { x: 0, y: strip.y / (plan.scale * height), width: plan.width / (plan.scale * width), height: strip.height / (plan.scale * height) },
        use: "print",
        ...(options.signal && { signal: options.signal }),
      });
      blob = await toBlob(bitmap);
      bitmap.close();
    } catch (error) {
      if (!options.signal?.aborted) console.warn("print: a page cannot be drawn", error);
    }
    if (!blob) return drop();
    sheets.push({ url: URL.createObjectURL(blob), top: (strip.y / plan.height) * height, height: (strip.height / plan.height) * height });
  }
  return { sheets, paper };
}

/**
 * Draws the pages, then opens the browser's print dialog on them in a hidden
 * frame of this page, built element by element. Resolves once the dialog
 * has closed, false when nothing was printed (no page drawn, or aborted).
 * A page that cannot be drawn or read back (an image the frame showed from
 * another origin without CORS) is left out. The page's policy must allow
 * `blob:` images.
 *
 * Pages whose size is known (`PicturesState.paper`) are printed on paper of
 * that size, as the file means them for paper; others as pictures fitted to
 * the paper. Of a workbook, the sheet shown is printed, on the pages its
 * print settings make.
 */
export async function printPictures(pictures: PicturesController, options: PrintOptions = {}): Promise<boolean> {
  await pictures.forPrint?.();
  const state = pictures.get();
  const paper = state.printed ?? state.paper;
  const count = state.printed?.length ?? state.count;
  const pages = (options.pages ?? Array.from({ length: count }, (_, i) => i + 1)).filter((p) => Number.isSafeInteger(p) && p >= 1 && p <= count);
  const printed: Printed[] = [];
  const frame = document.createElement("iframe");
  try {
    for (const [i, page] of pages.entries()) {
      if (options.signal?.aborted) return false;
      const size = paper?.[page - 1];
      if (size) {
        const done = await paperPage(pictures, page, size, options);
        if (done) printed.push(done);
      } else {
        const bitmap = await pictures.render(page, options.longEdge ?? 2480);
        if (bitmap) {
          const blob = await toBlob(bitmap);
          bitmap.close();
          if (blob) printed.push({ sheets: [{ url: URL.createObjectURL(blob), top: 0, height: 0 }] });
        }
      }
      options.onProgress?.(i + 1, pages.length);
    }
    if (!printed.length || options.signal?.aborted) return false;

    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    Object.assign(frame.style, { position: "fixed", width: "0", height: "0", border: "0", visibility: "hidden" });
    document.body.append(frame);
    const doc = frame.contentDocument;
    const win = frame.contentWindow;
    if (!doc || !win) return false;
    Object.assign(doc.body.style, { margin: "0" });
    const loads: Promise<unknown>[] = [];
    const show = (img: HTMLImageElement, url: string) => {
      img.src = url;
      loads.push(img.decode().catch(() => undefined));
    };
    /** A `@page` rule for each size of paper, by its size. */
    const papers = new Map<string, string>();
    let rules = "";
    for (const [i, { sheets, paper }] of printed.entries()) {
      const after = i < printed.length - 1 ? "page" : "auto";
      if (!paper) {
        const img = doc.createElement("img");
        Object.assign(img.style, { display: "block", maxWidth: "100%", maxHeight: "100vh", margin: "0 auto", breakAfter: after });
        doc.body.append(img);
        show(img, sheets[0]!.url);
        continue;
      }
      const [width, height] = paper;
      const size = `${width}pt ${height}pt`;
      let name = papers.get(size);
      if (name === undefined) {
        papers.set(size, (name = `paper${papers.size}`));
        // Without a name, for a browser that knows none.
        if (papers.size === 1) rules += `@page{size:${size};margin:0}`;
        rules += `@page ${name}{size:${size};margin:0}`;
      }
      const box = doc.createElement("div");
      Object.assign(box.style, { position: "relative", width: `${width}pt`, height: `${height}pt`, overflow: "hidden", breakAfter: after });
      box.style.setProperty("page", name);
      for (const sheet of sheets) {
        const img = doc.createElement("img");
        Object.assign(img.style, { position: "absolute", display: "block", left: "0", top: `${sheet.top}pt`, width: `${width}pt`, height: `${sheet.height}pt` });
        box.append(img);
        show(img, sheet.url);
      }
      doc.body.append(box);
    }
    if (rules) {
      // Constructed, which a policy without `'unsafe-inline'` styles allows.
      const sheet = new (win as Window & typeof globalThis).CSSStyleSheet();
      sheet.replaceSync(rules);
      doc.adoptedStyleSheets = [sheet];
    }
    await Promise.all(loads);
    if (options.signal?.aborted) return false;
    await new Promise<void>((resolve) => {
      win.addEventListener("afterprint", () => resolve(), { once: true });
      win.focus();
      const start = performance.now();
      win.print();
      // A `print` that blocked until the dialog closed is over, `afterprint` or not.
      if (performance.now() - start > 500) resolve();
    });
    return true;
  } finally {
    // After the dialog: some browsers read the images while it is open.
    setTimeout(() => {
      frame.remove();
      for (const { sheets } of printed) for (const { url } of sheets) URL.revokeObjectURL(url);
    }, 1000);
  }
}
