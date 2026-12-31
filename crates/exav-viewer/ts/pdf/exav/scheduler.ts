/**
 * The worker's queue. One step at a time: a slice of a page being recorded, or
 * one tile, or one read; then the worker yields, so that a cancel or a new
 * priority is heard before the next. Drawing one tile is a single call into the
 * module, and nothing is heard during it.
 */
import { MAX_LINK_AREAS, type PdfLayers } from "../engine.js";
import { TILE, type Answer, type DataJob, type DrawJob, type FilesData, type FromWorker,type Job, type LinkData, type NoteData, type OutlineEntryData,type Place, type Rank, type StructureData } from "./protocol.js";

/** What is used of the module `exav_viewer_pdf`. */
export interface PdfModule {
  /** The ranges of a file in parts that `page` is missing, as `from, to` pairs. */
  needs(page: number): Float64Array;
  /** The ranges the last reading that threw `need` was missing. */
  missing(): Float64Array;
  begin(page: number, use: string, sliceMs: number): boolean;
  resume(sliceMs: number): boolean;
  cancel(): void;
  /** The font files the page last recorded lacks characters from, a name a line. */
  wanted(): string;
  /** Whether it has characters no font drew. */
  lacking(): boolean;
  /** Those no file has: code point, flags and pixels an em each. */
  missingGlyphs(): Uint32Array;
  applyFonts(): void;
  forgetPictures?(page: number): void;
  tile(page: number, scale: number, x: number, y: number, width: number, height: number, background: number, hidden?: string, use?: string): {
    readonly gaps: string;
    takeRgba(): Uint8ClampedArray;
    free(): void;
  };
  text(page: number): {
    readonly text: string;
    readonly gaps: string;
    takeStarts(): Uint32Array;
    takeRuns(): Float64Array;
    takeEdges(): Float32Array;
    takeOrder(): Uint32Array;
    free(): void;
  };
  links(page: number): string;
  notes(page: number): string;
  attachments(page: number, max: number): string;
  attachment(id: string, maxBytes: number): Uint8Array;
  layers(): string;
  setLayers(off: string): void;
  structure(page: number): string;
  destination(id: string): string | undefined;
  outline(maxDepth: number, maxEntries: number): string;
  labels(): string;
  /** `options`: 1 ignores case, 2 accents. */
  find(page: number, quote: string, options: number): string;
}

export interface SchedulerHost {
  post(message: FromWorker, transfer: Transferable[]): void;
  /** Calls `step` after the messages that are waiting. */
  defer(step: () => void): void;
}

/** How long a slice of recording runs before the queue is looked at again. */
export const SLICE_MS = 8;

export interface Scheduler {
  add(job: Job): void;
  cancel(id: number): void;
  setRank(id: number, rank: Rank): void;
  /** What `id` was waiting for has been fed. */
  ready(id: number): void;
  /** Draws with the fonts given: the page held is recorded again. */
  applyFonts(): void;
  /** Gives back the pictures kept for `page`. */
  forget(page: number): void;
}

/** `waiting`: for parts of the file. */
type Queued = ((DrawJob & { tiles: number }) | DataJob) & { waiting?: boolean };

/** A trap leaves the instance unusable, and an exhausted stack surfaces as a `RangeError`. */
export const isTrap = (error: unknown): error is Error =>
  error instanceof RangeError || (typeof WebAssembly !== "undefined" && error instanceof WebAssembly.RuntimeError);

interface DestinationJson {
  page: number;
  fit: string;
  y?: number;
}

/** The fits that say how far down a page they lead. */
const VERTICAL = new Set(["XYZ", "FitH", "FitBH", "FitR"]);

export function createScheduler(pdf: PdfModule, host: SchedulerHost): Scheduler {
  const queue = new Map<number, Queued>();
  /** The page the module holds, recorded or being recorded. */
  let held: { page: number; use: string; done: boolean; fonts: boolean } | null = null;
  const holds = (job: DrawJob) => held?.page === job.page && held.use === (job.use ?? "screen");
  let running = false;
  let trapped = false;

  /** The most wanted job; among equals, one for the page held, else the oldest. */
  const pick = (): Queued | undefined => {
    let best: Queued | undefined;
    for (const job of queue.values()) {
      if (job.waiting) continue;
      if (!best || job.rank < best.rank || (job.rank === best.rank && job.type === "draw" && holds(job) && !(best.type === "draw" && holds(best)))) best = job;
    }
    return best;
  };

  const place = (id: string): Place | null => {
    const json = pdf.destination(id);
    if (json === undefined) return null;
    const d = JSON.parse(json) as DestinationJson;
    return { page: d.page, y: VERTICAL.has(d.fit) && typeof d.y === "number" ? d.y : null };
  };

  /** Without it the page has its text all the same. */
  const structureOf = (page: number): StructureData | null => {
    try {
      const data = JSON.parse(pdf.structure(page)) as Omit<StructureData, "elements"> & { elements: StructureData["elements"] | null };
      return data.elements && data.content.length ? { ...data, elements: data.elements } : null;
    } catch (error) {
      // Parts of the file to be read, or an instance of no more use.
      const message = error instanceof Error ? error.message : String(error);
      if (message === "need" || message === "whole" || isTrap(error)) throw error;
      console.warn("pdf: the structure of a page could not be read", error);
      return null;
    }
  };

  const read = (job: DataJob):{ value: Answer; transfer: Transferable[] } => {
    if (job.type === "text") {
      const t = pdf.text(job.page);
      try {
        const structure = structureOf(job.page);
        const value = { text: t.text, starts: t.takeStarts(), runs: t.takeRuns(), edges: t.takeEdges(), order: t.takeOrder(), gaps: t.gaps, ...(structure && { structure }) };
        return { value, transfer: [value.starts.buffer, value.runs.buffer, value.edges.buffer, value.order.buffer] as Transferable[] };
      } finally {
        t.free();
      }
    }
    if (job.type === "links") {
      const all = (JSON.parse(pdf.links(job.page)) as { links: { areas: number[][]; dest?: string; url?: string; named?: string; hidden?: true }[] }).links;
      const value: LinkData[] = [];
      let areas = 0;
      for (const link of all) {
        if (areas >= MAX_LINK_AREAS) break;
        if (link.hidden) continue;
        const to = link.dest === undefined ? null : place(link.dest);
        if (link.url === undefined && !to && link.named === undefined) continue;
        const kept = link.areas.slice(0, MAX_LINK_AREAS - areas);
        areas += kept.length;
        value.push({ areas: kept, ...(link.url !== undefined ? { url: link.url } : to ? { to } : { named: link.named! }) });
      }
      return { value, transfer: [] };
    }
    if (job.type === "comments") return { value: (JSON.parse(pdf.notes(job.page)) as { notes: NoteData[] }).notes, transfer: [] };
    if (job.type === "files") return { value: JSON.parse(pdf.attachments(job.page, job.maxFiles!)) as FilesData, transfer: [] };
    if (job.type === "file") {
      const value = pdf.attachment(job.file!, job.maxBytes!);
      return { value, transfer: [value.buffer] as Transferable[] };
    }
    if (job.type === "layers") return { value: JSON.parse(pdf.layers()) as PdfLayers, transfer: [] };
    if (job.type === "labels") return { value: (JSON.parse(pdf.labels()) as { labels: string[] | null }).labels, transfer: [] };
    if (job.type === "find") {
      const { matches } = JSON.parse(pdf.find(job.page, job.query!, 3)) as { matches: number[][][] };
      return { value: matches, transfer: [] };
    }
    // Entries with no title or destination are dropped here and must not count
    // against the limit, which the module's would.
    const found = JSON.parse(pdf.outline(job.maxDepth!, Infinity)) as { entries: { level: number; title: string; dest?: string }[]; gaps?: string };
    const entries: OutlineEntryData[] = [];
    for (const e of found.entries) {
      if (entries.length >= job.maxEntries!) break;
      const title = e.title.trim();
      const to = title && e.dest !== undefined ? place(e.dest) : null;
      if (to) entries.push({ title, level: e.level, to });
    }
    return { value: { entries, gaps: found.gaps ?? "" }, transfer: [] };
  };

  /** Parks `job` until `ranges` have been fed. */
  const park = (job: Queued, ranges: Float64Array) => {
    job.waiting = true;
    host.post({ type: "need", id: job.id, ranges }, [ranges.buffer]);
  };

  const fail = (job: Queued, error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    if (message === "need") return park(job, pdf.missing());
    if (message === "whole") {
      trapped = true;
      host.post({ type: "whole" }, []);
      return;
    }
    if (isTrap(error)) {
      trapped = true;
      host.post({ type: "trapped", id: job.id, message }, []);
      return;
    }
    queue.delete(job.id);
    if (job.type === "draw") held = null;
    host.post({ type: "failed", id: job.id, message }, []);
  };

  /** What the page just recorded lacks, said before its tiles. */
  const recorded = () => {
    if (!held?.done) return;
    const wanted = pdf.wanted().split("\n").filter(Boolean);
    const lacking = pdf.lacking();
    // Also those drawn from a picture made too small for this page.
    const glyphs = pdf.missingGlyphs();
    held.fonts = wanted.length > 0 || lacking || glyphs.length > 0;
    if (held.fonts) host.post({ type: "fonts", page: held.page, wanted, lacking, glyphs }, [glyphs.buffer]);
  };

  const drawTile = (job: DrawJob & { tiles: number }) => {
    const fonts = held!.fonts;
    const columns = Math.ceil(job.width / TILE);
    const x = (job.tiles % columns) * TILE;
    const y = Math.floor(job.tiles / columns) * TILE;
    const width = Math.min(TILE, job.width - x);
    const height = Math.min(TILE, job.height - y);
    const tile = pdf.tile(job.page, job.scale, job.x + x, job.y + y, width, height, job.background, undefined, job.use);
    let rgba: Uint8ClampedArray;
    let gaps: string;
    try {
      gaps = tile.gaps;
      rgba = tile.takeRgba();
    } finally {
      tile.free();
    }
    // The module's array is its own, of this tile's size.
    const image = rgba.buffer as ArrayBuffer;
    host.post({ type: "tile", id: job.id, x, y, width, height, image, gaps, fonts }, [image]);
    job.tiles++;
    if (job.tiles >= columns * Math.ceil(job.height / TILE)) {
      queue.delete(job.id);
      host.post({ type: "done", id: job.id }, []);
    }
  };

  const step = () => {
    const job = pick();
    if (!job || trapped) {
      running = false;
      return;
    }
    try {
      // Before a page is interpreted, all of it has to be there.
      const starts = job.type === "text" || job.type === "find" || (job.type === "draw" && !holds(job));
      const wanted = starts ? pdf.needs(job.page) : null;
      if (wanted?.length) {
        park(job, wanted);
      } else if (job.type !== "draw") {
        const { value, transfer } = read(job);
        queue.delete(job.id);
        host.post({ type: "done", id: job.id, value }, transfer);
      } else if (!holds(job)) {
        held = null;
        const use = job.use ?? "screen";
        held = { page: job.page, use, done: pdf.begin(job.page, use, SLICE_MS), fonts: false };
        recorded();
      } else if (!held!.done) {
        held!.done = pdf.resume(SLICE_MS);
        recorded();
      } else {
        drawTile(job);
      }
    } catch (error) {
      fail(job, error);
    }
    host.defer(step);
  };

  const wake = () => {
    if (running) return;
    running = true;
    host.defer(step);
  };

  return {
    add(job) {
      queue.set(job.id, job.type === "draw" ? { ...job, tiles: 0 } : job);
      wake();
    },
    cancel(id) {
      const job = queue.get(id);
      if (!job) return;
      queue.delete(id);
      // A page half recorded that nothing waits for is let go.
      if (held && !held.done && ![...queue.values()].some((j) => j.type === "draw" && j.page === held!.page)) {
        held = null;
        pdf.cancel();
      }
    },
    setRank(id, rank) {
      const job = queue.get(id);
      if (job) job.rank = rank;
    },
    ready(id) {
      const job = queue.get(id);
      if (!job) return;
      job.waiting = false;
      wake();
    },
    applyFonts() {
      pdf.applyFonts();
      held = null;
    },
    forget(page) {
      pdf.forgetPictures?.(page);
    },
  };
}
