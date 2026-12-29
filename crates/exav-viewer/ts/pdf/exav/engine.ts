/** An opened document, PDF or Office, as the viewer's pages use it. */
import { followTarget } from "../../frame/protocol.js";
import { clipRect } from "../../core/highlights.js";
import { throwIfAborted } from "../../core/pictures.js";
import { bitmapOf, createCanvas, release } from "../../core/raster.js";
import { writable, type Store } from "../../core/store.js";
import type { DocumentNote, Warning } from "../../core/types.js";
import { createFileList, PdfFileTooBig, type FileList } from "../files.js";
import { pageNotes } from "../notes.js";
import {
  MAX_LINK_AREAS,
  pageAction,
  renderDpr,
  type LoadedPdf,
  type PageArea,
  type PdfDestination,
  type PdfLayers,
  type PdfLink,
} from "../engine.js";
import { RANKS, type FilesData, type LinkData,type MatchData, type NoteData, type OutlineData, type Place, type TextData } from "./protocol.js";
import type { Result, Session, Tile } from "./session.js";
import { allAreas, buildTextLayer, indexRuns, quoteAreas, type TextIndex } from "./text.js";

const WHITE = 0xffffffff;

/** The module's gaps (`Gap`'s messages), as the warnings that say them. */
const GAPS: Record<string, string> = {
  "the time limit of the page ran out": "pdf_page_time",
  "the page is larger than the scene limit, and is cut": "pdf_page_cut",
  "more pixels were asked for than the limit allows": "pdf_page_cut",
  "a stream is over the object size limit, and is cut": "pdf_page_cut",
  "a picture is over the pixel limit": "pdf_picture_too_large",
  "a picture did not decode": "pdf_picture_unreadable",
  "a font is missing: its text is not drawn as written": "pdf_font_missing",
  "an annotation did not load": "pdf_annotation",
  "the file is damaged and was read in part: pages may be missing": "pdf_damaged",
  // Its page is blank; the warning names it.
  "the page is lost: the file is damaged": "pdf_page_lost",
};

/** Warnings that name their pages, and the most they name. */
const NAMES_PAGES = new Set(["pdf_page_lost"]);
const MAX_NAMED_PAGES = 16;

function namedPages(pages: Set<number>): string[] {
  const sorted = [...pages].sort((a, b) => a - b).map(String);
  return sorted.length > MAX_NAMED_PAGES ? [...sorted.slice(0, MAX_NAMED_PAGES - 1), "…"] : sorted;
}

const XFA = "the file holds an XFA form, which is not drawn";

/** Documents opened in this realm, to tell one's destination ids from another's. */
let documents = 0;

export function wrap(
  session: Session,
  opened: { pages: number; sizes: Float64Array; warnings: string[] },
  ignored: boolean,
  notInParts: Store<boolean>,
  inParts: Store<boolean>,
  /** An Office file: a find looks through the pages' text here, and nothing is drawn for paper. */
  office = false,
): LoadedPdf {
  const serial = ++documents;
  // ── the files inside the document ──
  let files: { list: FileList; max: number } | undefined;
  /** What was asked for: a page (from 0), -1 the document's list, -2 the list and every page. */
  const filesAsked = new Set<number>();
  const readFile = async (id: string, maxBytes: number): Promise<Uint8Array> => {
    try {
      const result = await session.request({ type: "file", page: -1, file: id, maxBytes, rank: RANKS.data }).done;
      if (result.dead) throw new Error("the file could not be read");
      return result.value as Uint8Array;
    } catch (error) {
      if (error instanceof Error && error.message === "limit") throw new PdfFileTooBig(`more than ${maxBytes} bytes`);
      throw error;
    }
  };
  const askFiles = (page: number) => {
    if (!files || filesAsked.has(page) || filesAsked.has(-2)) return;
    filesAsked.add(page);
    const { list, max } = files;
    // Every page is read after what is drawn for the view.
    void session.request({ type: "files", page, maxFiles: max, rank: page === -2 ? RANKS.thumbnail : RANKS.data }).done.then(
      (result) => {
        if (result.dead) return;
        const data = result.value as FilesData;
        list.add(
          data.files.map((f) => ({ key: f.id, name: f.name, ...(f.description !== undefined && { description: f.description }), ...(f.size !== undefined && { size: f.size }), read: (maxBytes: number) => readFile(f.id, maxBytes) })),
          data.cut,
        );
      },
      (error) => console.warn("pdf: the files inside could not be listed", error),
    );
  };
  const sizes = Array.from({ length: opened.pages }, (_, i) => ({ width: opened.sizes[i * 2]!, height: opened.sizes[i * 2 + 1]! }));
  const sizeOf = (page: number) => {
    const size = sizes[page - 1];
    if (!size) throw new Error(`no page ${page}`);
    return size;
  };

  // ── what could not be shown, by the pages it is true of ──
  const found = new Map<string, Set<number>>();
  const warnings = writable<readonly Warning[]>([]);
  const warn = (key: string, page: number) => {
    let pages = found.get(key);
    if (!pages) found.set(key, (pages = new Set()));
    if (pages.has(page)) return;
    pages.add(page);
    warnings.set([...found].map(([k, p]) => ({ key: k, count: p.size, ...(NAMES_PAGES.has(k) && { names: namedPages(p) }) })));
  };
  if (ignored) warn("source_read_whole", 0);
  const saidWhole = () => {
    if (notInParts.get()) warn("source_not_in_parts", 0);
  };
  saidWhole();
  const unsubscribe = notInParts.subscribe(saidWhole);
  if (opened.warnings.includes(XFA)) warn("pdf_form", 0);
  const warnGaps = (gaps: string, page: number) => {
    for (const gap of gaps.split("\n")) if (gap) warn(GAPS[gap] ?? "pdf_content_missing", page);
  };

  // ── drawing ──
  const generation = new Map<HTMLCanvasElement, number>();
  const inFlight = new Map<HTMLCanvasElement, number>();
  /** The page each canvas shows, from 1. */
  const shownOn = new Map<HTMLCanvasElement, number>();
  const claim = (canvas: HTMLCanvasElement): number => {
    const mine = (generation.get(canvas) ?? 0) + 1;
    generation.set(canvas, mine);
    const job = inFlight.get(canvas);
    if (job !== undefined) session.cancel(job);
    inFlight.delete(canvas);
    return mine;
  };

  // ── canvases shown without text whose fonts are on their way ──
  const waiting = new Map<HTMLCanvasElement, number>();
  const fontWaits = writable<ReadonlySet<number>>(new Set());
  /** `page`: what `canvas` waits for, or null when it no longer does. */
  const awaits = (canvas: HTMLCanvasElement, page: number | null) => {
    if (page === null) waiting.delete(canvas);
    else waiting.set(canvas, page);
    const pages = new Set(waiting.values());
    const before = fontWaits.get();
    if (pages.size !== before.size || [...pages].some((p) => !before.has(p))) fontWaits.set(pages);
  };

  /** A missing font that fonts may yet give is not said. */
  const withoutFont = (gaps: string) => gaps.split("\n").filter((gap) => GAPS[gap] !== "pdf_font_missing").join("\n");

  /** Says what a drawing leaves out. */
  const note = (result: Result, page: number) => {
    if (result.dead) warn("pdf_page_not_drawn", page);
    else for (const tile of result.tiles) warnGaps(tile.fonts ? withoutFont(tile.gaps) : tile.gaps, page);
  };

  /**
   * Waits for the fonts a drawing lacked, when it did. True: it is to be drawn
   * again. When nothing more came, says what is missing.
   */
  const fontsCame = async (result: Result, page: number, before: number): Promise<boolean> => {
    if (result.dead || !result.tiles.some((t) => t.fonts)) return false;
    const gaps = result.tiles.map((t) => t.gaps);
    if ((await session.fontsSettled()) > before) return true;
    for (const g of gaps) warnGaps(g, page);
    return false;
  };

  /** A drawing, asked again while fonts come for it. `onJob` hears of each request. */
  const drawn = async (job: () => ReturnType<Session["request"]>, page: number, onJob: (id: number) => void = () => {}, signal?: AbortSignal): Promise<Result> => {
    for (;;) {
      const before = session.fontsVersion();
      const r = job();
      onJob(r.id);
      const result = await r.done;
      note(result, page);
      // The tiles are kept until it is known that they are the last.
      if (!(await fontsCame(result, page, before)) || signal?.aborted) return result;
    }
  };

  /** The tiles of a drawing onto `ctx`. `opaque`: drawn on white, so put as they are. */
  const paint = (ctx: CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D, result: Result, opaque: boolean) => {
    if (result.dead) return;
    for (const tile of result.tiles) {
      const pixels = new ImageData(new Uint8ClampedArray(tile.image), tile.width, tile.height);
      if (opaque) ctx.putImageData(pixels, tile.x, tile.y);
      else {
        // Put on a canvas of its own first, to lie over the background.
        const { canvas, ctx: of } = createCanvas(tile.width, tile.height, true);
        of.putImageData(pixels, 0, 0);
        ctx.drawImage(canvas, tile.x, tile.y);
        release(canvas);
      }
    }
  };

  const fill = (ctx: CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D, colour: string, width: number, height: number) => {
    ctx.fillStyle = colour;
    ctx.fillRect(0, 0, width, height);
  };

  // ── text ──
  const readText = (page: number) => {
    const r = session.request({ type: "text", page: page - 1, rank: RANKS.data });
    return {
      id: r.id,
      data: r.done.then((result) => {
        if (result.dead) {
          warn("pdf_page_not_drawn", page);
          throw new Error(`the text of page ${page} cannot be read`);
        }
        const data = result.value as TextData;
        // A missing font shows in the drawing, which waits for the fonts.
        warnGaps(withoutFont(data.gaps), page);
        return data;
      }),
    };
  };
  const indexes = new Map<number, Promise<TextIndex>>();
  const notesOf = new Map<number, Promise<DocumentNote[]>>();

  // ── links ──
  const destinations = new Map<string, PdfDestination>();
  const destinationOf = (to: Place): PdfDestination | null => {
    const size = sizes[to.page];
    if (!size) return null;
    const offset = to.y === null || !(size.height > 0) ? null : Math.min(1, Math.max(0, to.y / size.height));
    return { pageNumber: to.page + 1, offset };
  };

  const loaded: LoadedPdf = {
    numPages: opened.pages,
    warnings,
    fontWaits,
    async pageSize(page) {
      return { ...sizeOf(page) };
    },
    async pageAspect(page) {
      const { width, height } = sizeOf(page);
      return width / height;
    },
    async renderPageToBlob(page, scale) {
      const size = sizeOf(page);
      const width = Math.max(1, Math.floor(size.width * scale));
      const height = Math.max(1, Math.floor(size.height * scale));
      const result = await drawn(() => session.request({ type: "draw", page: page - 1, scale, x: 0, y: 0, width, height, background: WHITE, rank: RANKS.thumbnail }), page);
      if (result.dead) throw new Error(`page ${page} cannot be drawn`);
      const { canvas, ctx } = createCanvas(width, height, true);
      try {
        fill(ctx, "#ffffff", width, height);
        paint(ctx, result, true);
        const blob = await new Promise<Blob | null>((resolve) => (canvas as HTMLCanvasElement).toBlob(resolve, "image/png"));
        if (!blob) throw new Error("could not encode the page");
        return blob;
      } finally {
        release(canvas);
      }
    },
    async renderPageRegion(page, { width, height, region, background, signal, priority = "screen", use }) {
      throwIfAborted(signal);
      const size = sizeOf(page);
      // Whole pixels were chosen for the picture; the scale makes the region fill them.
      const scale = width / (region.width * size.width);
      // On white the module blends as on paper; any other ground goes under the page afterwards.
      const white = /^(#fff|#ffffff|white)$/i.test(background);
      const ask = () =>
        session.request({
          type: "draw",
          page: page - 1,
          scale,
          x: region.x * size.width * scale,
          y: region.y * size.height * scale,
          width,
          height,
          background: white ? WHITE : 0,
          rank: RANKS[priority],
          ...(use && { use }),
        });
      let job = 0;
      const stop = () => session.cancel(job);
      signal?.addEventListener("abort", stop, { once: true });
      let result: Result;
      try {
        result = await drawn(ask, page, (id) => (job = id), signal);
      } finally {
        signal?.removeEventListener("abort", stop);
      }
      if (result.dead) throw new Error(`page ${page} cannot be drawn`);
      throwIfAborted(signal);
      const { canvas, ctx } = createCanvas(width, height);
      try {
        fill(ctx, background, width, height);
        paint(ctx, result, white);
        return await bitmapOf(canvas);
      } finally {
        release(canvas);
      }
    },
    renderPageTo(canvas, page, cssWidth, region, priority = "screen") {
      const mine = claim(canvas);
      let width = 0;
      let height = 0;
      let done: Promise<Result>;
      const before = session.fontsVersion();
      try {
        const size = sizeOf(page);
        const dpr = renderDpr();
        const scale = (cssWidth / size.width) * dpr;
        width = Math.max(1, Math.floor(region ? region.width * dpr : size.width * scale));
        height = Math.max(1, Math.floor(region ? region.height * dpr : size.height * scale));
        const x = region ? region.x * dpr : 0;
        const y = region ? region.y * dpr : 0;
        const r = session.request({ type: "draw", page: page - 1, scale, x, y, width, height, background: WHITE, rank: RANKS[priority] });
        inFlight.set(canvas, r.id);
        shownOn.set(canvas, page);
        done = r.done;
      } catch (error) {
        return Promise.reject(error);
      }
      return done.then(
        (result) => {
          if (generation.get(canvas) !== mine) return false;
          inFlight.delete(canvas);
          note(result, page);
          // Resized and filled in one task: the old picture stays until the new one is there.
          canvas.width = width;
          canvas.height = height;
          // Only pictures are put on it: a canvas in memory takes them without a
          // trip to the graphics processor, which is slow in some browsers.
          const ctx = canvas.getContext("2d", { willReadFrequently: true });
          if (ctx) {
            fill(ctx, "#ffffff", width, height);
            paint(ctx, result, true);
          }
          // Shown as it is; drawn again when the fonts it lacked have come.
          awaits(canvas, !result.dead && result.tiles.some((t) => t.fonts) ? page : null);
          void fontsCame(result, page, before).then((again) => {
            if (generation.get(canvas) !== mine) return;
            if (!again) return awaits(canvas, null);
            return loaded.renderPageTo(canvas, page, cssWidth, region, priority).catch((error) => console.warn("pdf: could not draw a page again", error));
          });
          return true;
        },
        (error) => {
          if (generation.get(canvas) !== mine) return false;
          inFlight.delete(canvas);
          awaits(canvas, null);
          throw error;
        },
      );
    },
    cancelRender(canvas) {
      claim(canvas);
      awaits(canvas, null);
      const page = shownOn.get(canvas);
      shownOn.delete(canvas);
      if (page !== undefined && ![...shownOn.values()].includes(page)) session.forget(page - 1);
    },
    setPriority(canvas, priority) {
      const job = inFlight.get(canvas);
      if (job !== undefined) session.setRank(job, RANKS[priority]);
    },
    async outline(limits) {
      try {
        const r = session.request({ type: "outline", page: -1, rank: RANKS.data, maxDepth: limits?.maxDepth ?? 3, maxEntries: limits?.maxEntries ?? 200 });
        const result = await r.done;
        if (result.dead) return [];
        return (result.value as OutlineData[]).flatMap((e) => {
          const to = destinationOf(e.to);
          return to ? [{ title: e.title, depth: e.level, ...to }] : [];
        });
      } catch {
        return [];
      }
    },
    textLayer(page, container) {
      let cancelled = false;
      let id: number | undefined;
      const done = (async () => {
        const size = sizeOf(page);
        const r = readText(page);
        id = r.id;
        const data = await r.data;
        if (cancelled) throw new DOMException("cancelled", "AbortError");
        if (buildTextLayer(container, data, size)) warn("pdf_text_cut", page);
      })();
      return {
        done,
        cancel() {
          cancelled = true;
          if (id !== undefined) session.cancel(id);
        },
      };
    },
    files(max) {
      if (!files) {
        files = { list: createFileList(max), max };
        // A file read in parts is not read whole for this: the pages' files come as they are shown (`links`).
        askFiles(inParts.get() ? -1 : -2);
      }
      return files.list.store;
    },
    async links(page) {
      // Once a page shown.
      askFiles(page - 1);
      try {
        const size = sizeOf(page);
        const result = await session.request({ type: "links", page: page - 1, rank: RANKS.data }).done;
        if (result.dead) return [];
        const links: PdfLink[] = [];
        let count = 0;
        (result.value as LinkData[]).forEach((link, n) => {
          const areas: PageArea[] = [];
          for (const [x, y, width, height] of link.areas as [number, number, number, number][]) {
            if (count >= MAX_LINK_AREAS) break;
            const area = clipRect({ x: x / size.width, y: y / size.height, width: width / size.width, height: height / size.height });
            if (!area) continue;
            areas.push(area);
            count++;
          }
          if (!areas.length) return;
          if (link.url !== undefined) {
            // What the file says: http(s) and mailto: alone make a link.
            const url = followTarget(link.url);
            if (url) links.push({ url, areas });
          } else if (link.named !== undefined) {
            const action = pageAction(link.named);
            if (action) links.push({ action, areas });
          } else {
            const to = destinationOf(link.to!);
            if (!to) return;
            const id = `${serial}.${page}.${n}`;
            destinations.set(id, to);
            links.push({ dest: id, areas });
          }
        });
        return links;
      } catch {
        return [];
      }
    },
    async destination(id) {
      return destinations.get(id) ?? null;
    },
    async notes(page, signal) {
      throwIfAborted(signal);
      let read = notesOf.get(page);
      if (!read) {
        const size = sizeOf(page);
        // With a signal it is the list reading ahead, behind what is drawn for the view.
        const r = session.request({ type: "notes", page: page - 1, rank: signal ? RANKS.thumbnail : RANKS.data });
        read = r.done.then((result) => (result.dead ? [] : pageNotes(page, result.value as NoteData[], size)));
        notesOf.set(page, read);
        read.catch(() => notesOf.delete(page));
      }
      const notes = await read;
      throwIfAborted(signal);
      return notes;
    },
    async findText(page, quote) {
      const size = sizeOf(page);
      let index = indexes.get(page);
      if (!index) {
        index = readText(page).data.then(indexRuns);
        indexes.set(page, index);
        index.catch(() => indexes.delete(page));
      }
      return quoteAreas(await index, size, quote);
    },
    async findOnPage(page, query, signal) {
      throwIfAborted(signal);
      const size = sizeOf(page);
      if (office) {
        let index = indexes.get(page);
        if (!index) {
          index = readText(page).data.then(indexRuns);
          indexes.set(page, index);
          index.catch(() => indexes.delete(page));
        }
        const read = await index;
        throwIfAborted(signal);
        return allAreas(read, size, query);
      }
      // Behind what is drawn for the view.
      const r = session.request({ type: "find", page: page - 1, query, rank: RANKS.thumbnail });
      const stop = () => session.cancel(r.id);
      signal?.addEventListener("abort", stop, { once: true });
      try {
        const result = await r.done;
        if (result.dead) {
          warn("pdf_page_not_drawn", page);
          return [];
        }
        return (result.value as MatchData).flatMap((quads) => {
          const areas = quads.flatMap((q) => {
            const xs = [q[0]!, q[2]!, q[4]!, q[6]!];
            const ys = [q[1]!, q[3]!, q[5]!, q[7]!];
            const x = Math.min(...xs);
            const y = Math.min(...ys);
            return clipRect({ x: x / size.width, y: y / size.height, width: (Math.max(...xs) - x) / size.width, height: (Math.max(...ys) - y) / size.height }) ?? [];
          });
          // A match wholly off the page shows nowhere and is not counted.
          return areas.length ? [areas] : [];
        });
      } finally {
        signal?.removeEventListener("abort", stop);
      }
    },
    printUse: !office,
    async layers() {
      try {
        const result = await session.request({ type: "layers", page: -1, rank: RANKS.data }).done;
        const value = result.dead ? null : (result.value as PdfLayers);
        return value?.layers.length ? value : null;
      } catch {
        return null;
      }
    },
    setLayers(off) {
      session.setLayers(off.join(","));
      // What was read said what was hidden then.
      indexes.clear();
      notesOf.clear();
      destinations.clear();
    },
    async labels() {
      try {
        const result = await session.request({ type: "labels", page: -1, rank: RANKS.data }).done;
        return result.dead ? null : (result.value as string[] | null);
      } catch {
        return null;
      }
    },
    destroy() {
      for (const canvas of [...generation.keys()]) claim(canvas);
      generation.clear();
      shownOn.clear();
      indexes.clear();
      notesOf.clear();
      destinations.clear();
      unsubscribe();
      session.destroy();
    },
  };
  return loaded;
}
