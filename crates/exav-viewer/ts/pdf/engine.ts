/**
 * What the reader, the renderer and the rasteriser ask of an engine that draws
 * pages: PDFs' is in `exav/`, Word's and PowerPoint's in `../office/exav/`.
 */
import type { Store } from "../core/store.js";
import type { ByteRanges, DocumentComment, RasterRect, Warning } from "../core/types.js";
import type { PdfFiles } from "./files.js";

/** The engine cannot run here: it did not load, or the browser lacks what it needs. */
export class PdfEngineError extends Error {
  readonly code = "pdf_engine";
  override name = "PdfEngineError";
}

/** Part of a page, in CSS pixels of the page drawn at a given width. */
export interface PageRegion {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** Part of a page, in fractions of its width and height as shown (rotation applied). */
export type PageArea = PageRegion;

/** The named actions of a link that are followed: each moves among the pages. */
export const PAGE_ACTIONS = { NextPage: "next", PrevPage: "prev", FirstPage: "first", LastPage: "last" } as const;
export type PageAction = (typeof PAGE_ACTIONS)[keyof typeof PAGE_ACTIONS];

/** The action of `name`, or null for one that is not followed. */
export function pageAction(name: unknown): PageAction | null {
  return typeof name === "string" && Object.hasOwn(PAGE_ACTIONS, name) ? PAGE_ACTIONS[name as keyof typeof PAGE_ACTIONS] : null;
}

/**
 * A link on a page: one area per line it covers, and an absolute http(s) or
 * `mailto:` address (through `followTarget`), a destination in the document
 * (an id for `destination()` of the same document only), or a move among its
 * pages.
 */
export type PdfLink = { areas: PageArea[]; url: string } | { areas: PageArea[]; dest: string } | { areas: PageArea[]; action: PageAction };

/** The document's layers, as its own list has them. */
export interface PdfLayers {
  /** `view` and `print`: whether it shows by default. `locked`: the reader may not switch it. Each is left out when false. */
  layers: readonly { id: string; name: string; locked?: boolean; view?: boolean; print?: boolean }[];
  /** The list shown to a person: a layer (an index into `layers`) or a heading, `level` deep. */
  order: readonly ({ level: number; layer: number } | { level: number; label: string })[];
  /** Sets of which at most one is on: indices into `layers`. */
  radioGroups: readonly (readonly number[])[];
}

/** Where a destination is: its page (1-based), and how far down as a fraction of the page's height, or null. */
export interface PdfDestination {
  pageNumber: number;
  offset: number | null;
}

/** Link areas kept for one page: a file can hold any number. */
export const MAX_LINK_AREAS = 1000;

/**
 * How much a drawing is waited for: it is in view, it is close to the view and
 * may come into it, or it is a picture that is not of what is in view.
 */
export type PdfPriority = "screen" | "near" | "thumbnail";

/**
 * `data` becomes the engine's: it may be detached. `ranges`: read as the
 * engine needs them. A read that fails while the document opens fails `open`;
 * `onError` hears of one that fails later, and the engine must not wait for it
 * forever without saying so.
 */
export type PdfSource = { url: string } | { data: Uint8Array } | { ranges: ByteRanges; onError?: (error: unknown) => void };

/** One entry of a document's own outline, flattened. */
export interface PdfOutlineEntry {
  title: string;
  /** 1-based. */
  pageNumber: number;
  /** 0 at the top level. */
  depth: number;
  /** Fraction of the page's height, or null for a destination with no position. */
  offset: number | null;
}

/**
 * An open document. Pages are 1-based. A plain object: callers copy it with a
 * spread, so its methods must not use `this`.
 */
export interface LoadedPdf {
  numPages: number;
  /** PowerPoint: the speaker notes of each slide, "" where it has none. */
  speakerNotes?: readonly string[];
  /**
   * Of a document whose first pages were given alone: all of it once laid out
   * (the taker destroys it), "failed" if it cannot be. Absent when this is all.
   */
  more?: Store<LoadedPdf | null | "failed">;
  /** True while the file is read in parts, for an engine that does (PDFs'). Absent: it is whole. */
  inParts?: Store<boolean>;
  /** In PDF points (CSS pixels at scale 1), rotation applied. Rejects when the page cannot be read. */
  pageSize(page: number): Promise<{ width: number; height: number }>;
  /** Width over height, without drawing. */
  pageAspect(page: number): Promise<number>;
  /** The page at `scale`, on white, as PNG. */
  renderPageToBlob(page: number, scale: number): Promise<Blob>;
  /**
   * `region` of the page (fractions of it, which may reach past its edges)
   * drawn as a picture of `width` by `height` px on `background` (a CSS
   * colour; transparent where the page draws nothing and it is transparent).
   * The caller closes it. Rejects with an `AbortError` or the engine's own
   * error when `signal` aborts. `priority` defaults to "screen".
   */
  renderPageRegion(
    page: number,
    view: { width: number; height: number; region: RasterRect; background: string; signal?: AbortSignal; priority?: PdfPriority; use?: "print" },
  ): Promise<ImageBitmap>;
  /**
   * Draws `page` into `canvas` as if it were `cssWidth` CSS pixels wide, at
   * `renderDpr()` device pixels each, on white; with `region`, only that part
   * (CSS pixels of the page at that width). Sets the bitmap size, not the CSS
   * size. The canvas keeps its picture until the new one replaces it whole.
   * The newest call for a canvas wins: an overtaken or cancelled one resolves
   * false and does not touch the canvas. Rejects when the page cannot be
   * drawn. `priority` (default "screen") says which waiting drawing goes
   * first; an engine may draw in any order.
   */
  renderPageTo(canvas: HTMLCanvasElement, page: number, cssWidth: number, region?: PageRegion, priority?: PdfPriority): Promise<boolean>;
  /** Stops what is drawing into `canvas`, quietly. Call before freeing it. */
  cancelRender(canvas: HTMLCanvasElement): void;
  /** How much the drawing waiting for `canvas` is now wanted: a page can come into view after it was asked for. */
  setPriority(canvas: HTMLCanvasElement, priority: PdfPriority): void;
  /** What this engine could not show of the pages, so far. Absent when the engine reports nothing. */
  warnings?: Store<readonly Warning[]>;
  /** The pages, from 1, on screen without text whose fonts are on their way. */
  fontWaits?: Store<ReadonlySet<number>>;
  /**
   * The files inside the document, at most `max` (0: all). Reading starts at
   * the first call. Absent when the engine cannot list them.
   */
  files?(max: number): Store<PdfFiles>;
  /** At most `maxDepth` levels and `maxEntries` entries (default 3 and 200); a broken outline is empty. */
  outline(limits?: { maxDepth?: number; maxEntries?: number }): Promise<PdfOutlineEntry[]>;
  /**
   * Builds the page's text in `container` (`div.exav-viewer-pdf-text` over the
   * drawing): transparent text to select and copy, in reading order. The
   * stylesheet expects `span` and `br` elements it positions absolutely (a
   * `span` a run, with `--font-height` in PDF units, `--scale-x`, `--rotate`,
   * in elements without a position of their own if any), the layer's size and `--total-scale-factor` set
   * by the engine from `--scale-factor` (CSS pixels per PDF point, set on an
   * ancestor, so that a zoom needs no new layout), and `data-main-rotation` on
   * the container for a turned page. The reader appends one element of its own
   * after `done` resolves. `done` rejects when cancelled or when the text
   * cannot be read; after `cancel`, nothing more is added.
   */
  textLayer(page: number, container: HTMLElement): { done: Promise<void>; cancel(): void };
  /** The links of `page`, at most `MAX_LINK_AREAS` areas. Never rejects: none when they cannot be read. */
  links(page: number): Promise<PdfLink[]>;
  /** Where a link's `dest` leads, or null (also for an id this document did not hand out). Never rejects. */
  destination(dest: string): Promise<PdfDestination | null>;
  /**
   * The boxes of `quote` on `page` (`findQuote` matching, a box per run of
   * text it covers), or null when the page does not have it. Rejects when
   * the page's text cannot be read.
   */
  findText(page: number, quote: string): Promise<PageArea[] | null>;
  /**
   * The matches of `query` on `page`, in reading order, each as the boxes it
   * covers; case and accents do not count. Rejects when `signal` aborts or the
   * page's text cannot be read. Absent where the engine cannot search.
   */
  findOnPage?(page: number, query: string, signal?: AbortSignal): Promise<PageArea[][]>;
  /**
   * The comments of `page` (1-based), in the file's order. Rejects when `signal`
   * aborts or the page's annotations cannot be read. Absent where the engine
   * reports none.
   */
  comments?(page: number, signal?: AbortSignal): Promise<DocumentComment[]>;
  /**
   * The document says at once that it has comments, as a Word file does:
   * `comments` gives all of them, or leaves some out. Absent where only the
   * pages tell.
   */
  commentsKnown?: "all" | "cut";
  /**
   * The document's layers, or null where it has none or they cannot be read.
   * Absent where the engine cannot switch them.
   */
  layers?(): Promise<PdfLayers | null>;
  /**
   * The layers off from here on, by their ids: what is drawn, read, found and
   * linked after this follows. Present with `layers`.
   */
  setLayers?(off: readonly string[]): void;
  /**
   * `renderPageRegion` takes `use: "print"`, and draws what the file means for
   * paper (the annotations' Print flag, the layers' print state).
   */
  printUse?: boolean;
  /** The pages' own numbers ("iv", "A-3"), one a page, where the file has them; null where it has none. Never rejects. */
  labels(): Promise<string[] | null>;
  /** Frees the document; drawings in flight end as cancelled. */
  destroy(): void;
}

/** Asks for the password of the document being opened; `wrong`: the last one did not open it. */
export type AskPassword = (wrong: boolean) => Promise<string>;

export interface PdfEngine {
  /**
   * Rejects with an `AbortError` when `signal` aborts, with the failed read's
   * error, or the engine's own. An encrypted document asks `password`, and is
   * refused without it.
   */
  open(source: PdfSource, signal?: AbortSignal, password?: AskPassword): Promise<LoadedPdf>;
  /** Device pixels per CSS pixel for rendering: the screen's, at most 2. */
  renderDpr(): number;
}

export function renderDpr(): number {
  return Math.min((typeof window !== "undefined" && window.devicePixelRatio) || 1, 2);
}
