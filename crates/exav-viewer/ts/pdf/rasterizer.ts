/**
 * PDF pages drawn into pictures, for hosts that keep rasters of their own
 * (sheets for offline use, thumbnails, a `DetailSource`).
 *
 * Documents stay open by id, at most `maxOpen` of them (the least recently used
 * is forgotten). The engine draws off the main thread on its own, and a call
 * not answered in `timeoutMs` closes its document.
 */
import { timeLimit } from "../core/time-limit.js";
import { PdfEngineError, type LoadedPdf, type PdfEngine } from "./engine.js";

export interface RasterizerParts {
  createEngine(config: { assetBase: string }): PdfEngine;
}

export interface RasterizerConfig {
  assetBase?: string;
  maxOpen?: number;
  /** Default 60_000. 0: no time limit. */
  timeoutMs?: number;
}

type Region = { x: number; y: number; width: number; height: number };

export interface PdfRasterizer {
  /** Transfers the bytes. Resolves false when the file does not parse. */
  open(id: string, data: ArrayBuffer): Promise<boolean>;
  forget(id: string): void;
  /** A whole page, its longest side `longEdge` px, on white, as PNG. */
  draw(id: string, page: number, longEdge: number): Promise<Blob | null>;
  /** Part of a page (fractions) at `pageWidth` device px. Null when superseded. */
  region(id: string, page: number, pageWidth: number, region: Region, slot: string): Promise<ImageBitmap | null>;
  /** Downscales an already rasterised PNG, never up. */
  shrink(data: ArrayBuffer, longEdge: number): Promise<Blob | null>;
  /** Closes every open document. */
  destroy(): void;
  readonly maxOpen: number;
  readonly timeoutMs: number;
}

/** The ids of the open documents, the least recently used first. */
interface Recent {
  add(id: string): void;
  /** Used: a no-op for a document that is not open. */
  touch(id: string): void;
  drop(id: string): void;
  /** The one to forget when there are more than `max`. */
  over(max: number): string | undefined;
}

function createRecent(): Recent {
  const ids = new Set<string>();
  return {
    add(id) {
      ids.delete(id);
      ids.add(id);
    },
    touch: (id) => void (ids.delete(id) && ids.add(id)),
    drop: (id) => void ids.delete(id),
    over: (max) => (ids.size > max ? ids.values().next().value : undefined),
  };
}

/** A document open, or being opened. */
interface Held {
  doc: Promise<LoadedPdf>;
  abort: AbortController;
  opened: Promise<boolean>;
}

export function createRasterizer(parts: RasterizerParts, config: RasterizerConfig = {}): PdfRasterizer {
  const maxOpen = config.maxOpen ?? 3;
  const timeoutMs = config.timeoutMs ?? 60_000;
  const engine = parts.createEngine({ assetBase: config.assetBase ?? "/exav-viewer/" });
  const recent = createRecent();
  const docs = new Map<string, Held>();
  const latest = new Map<string, number>();
  let n = 0;
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: () => Promise<T>) => {
    const run = queue.then(f, f);
    queue = run.catch(() => undefined);
    return run;
  };
  const forget = (id: string) => {
    recent.drop(id);
    const held = docs.get(id);
    docs.delete(id);
    // One still being opened is stopped: the engine may never answer.
    held?.abort.abort();
    void held?.doc.then((d) => d.destroy()).catch(() => undefined);
  };
  /** `run`, or null and the document closed when it takes over `timeoutMs`. */
  const within = <T>(id: string, run: Promise<T>): Promise<T | null> => {
    const held = docs.get(id);
    let stopTimer = () => {};
    const late = new Promise<null>((resolve) => {
      stopTimer = timeLimit(timeoutMs, () => {
        if (docs.get(id) === held) forget(id);
        resolve(null);
      });
    });
    return Promise.race([run, late]).finally(() => stopTimer());
  };
  const canvasBlob = (canvas: HTMLCanvasElement) =>
    new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png")).finally(() => {
      canvas.width = 0;
      canvas.height = 0;
    });
  return {
    maxOpen,
    timeoutMs,
    async open(id, data) {
      // The document this one takes the place of.
      forget(id);
      recent.add(id);
      for (let old = recent.over(maxOpen); old !== undefined; old = recent.over(maxOpen)) forget(old);
      const abort = new AbortController();
      const doc = engine.open({ data: new Uint8Array(data) }, abort.signal);
      const opened = doc.then(
        () => true,
        (error): boolean | Promise<boolean> => {
          const now = docs.get(id);
          // Opened again meanwhile: both calls are about the newer document.
          if (now && now !== held) return now.opened;
          docs.delete(id);
          recent.drop(id);
          if (error instanceof PdfEngineError) throw error;
          return false;
        },
      );
      const held: Held = { doc, abort, opened };
      docs.set(id, held);
      return (await within(id, opened)) ?? false;
    },
    forget,
    draw(id, page, longEdge) {
      recent.touch(id);
      const draw = async () => {
        const doc = await docs.get(id)?.doc;
        if (!doc || page < 1 || page > doc.numPages) return null;
        const size = await doc.pageSize(page);
        return doc.renderPageToBlob(page, longEdge / Math.max(size.width, size.height, 1));
      };
      return serial(() => within(id, draw())).catch(() => null);
    },
    region(id, page, pageWidth, region, slot) {
      recent.touch(id);
      const mine = ++n;
      latest.set(slot, mine);
      const draw = async () => {
        const doc = await docs.get(id)?.doc;
        if (!doc || page < 1 || page > doc.numPages) return null;
        const size = await doc.pageSize(page);
        const pageHeight = (pageWidth * size.height) / size.width;
        return doc.renderPageRegion(page, {
          width: Math.max(1, Math.floor(region.width * pageWidth)),
          height: Math.max(1, Math.floor(region.height * pageHeight)),
          region,
          background: "#ffffff",
        });
      };
      return serial(async () => (latest.get(slot) === mine ? within(id, draw()) : null)).catch(() => null);
    },
    shrink: (data, longEdge) =>
      serial(async () => {
        const source = await createImageBitmap(new Blob([data], { type: "image/png" }));
        try {
          const longest = Math.max(source.width, source.height);
          const scale = longest > 0 ? Math.min(1, longEdge / longest) : 1;
          const canvas = document.createElement("canvas");
          canvas.width = Math.max(1, Math.round(source.width * scale));
          canvas.height = Math.max(1, Math.round(source.height * scale));
          const ctx = canvas.getContext("2d");
          if (!ctx) return null;
          ctx.fillStyle = "#ffffff";
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
          return canvasBlob(canvas);
        } finally {
          source.close();
        }
      }).catch(() => null),
    destroy() {
      for (const id of [...docs.keys()]) forget(id);
    },
  };
}
