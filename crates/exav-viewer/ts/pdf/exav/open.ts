/**
 * Opens PDFs with exav's own module, in a worker a document. Apart from
 * `engine.ts`, which the Office pages use too: they must not bring this worker.
 */
import { throwIfAborted } from "../../core/pictures.js";
import { writable } from "../../core/store.js";
import { PdfEngineError, renderDpr, type PdfEngine, type PdfSource } from "../engine.js";
import { wrap } from "./engine.js";
import { createFontStore, type PdfFonts } from "./fonts.js";
import { urlBytes, WHOLE_UNDER, type UrlBytes } from "./ranges.js";
import { createSession } from "./session.js";
import { unsupported } from "./support.js";

export function createExavWorker(): Worker {
  return new Worker(new URL("./exav.worker.js", import.meta.url), { type: "module" });
}

/**
 * A worker started before there is a file to give it, so that it loads the
 * module while the file is read. What it says meanwhile is kept for the session.
 */
function startEarly(start: () => Worker) {
  let early: Worker | null = start();
  const said: Event[] = [];
  early.onmessage = (event) => void said.push(event);
  early.onerror = (event) => void said.push(event);
  return {
    /** The one already started the first time, a new one after. */
    start(): Worker {
      const worker = early;
      early = null;
      if (!worker) return start();
      // The session sets its handlers as soon as it has the worker.
      queueMicrotask(() => {
        for (const event of said) (event.type === "error" ? worker.onerror : worker.onmessage)?.call(worker, event as never);
      });
      return worker;
    },
    end() {
      early?.terminate();
      early = null;
    },
  };
}

/** How the file is given to the session: all of it, or to be read by parts. */
async function reachOf(source: PdfSource, signal: AbortSignal): Promise<UrlBytes> {
  if ("data" in source) return { data: source.data };
  if ("url" in source) return urlBytes(source.url, signal);
  const { ranges } = source;
  if (ranges.size > WHOLE_UNDER) return { ranges };
  const data = await ranges.read(0, ranges.size, signal);
  if (data.length !== ranges.size) throw new Error("the file was read short");
  return { data };
}

/**
 * `comments: false`: the pages are drawn without the icons of their sticky notes.
 * `maxKeptPictureBytes`: as in `PdfOptions`.
 */
export function createPdfEngine(config: { assetBase?: string; fonts?: PdfFonts; comments?: boolean; maxKeptPictureBytes?: number; createWorker?: () => Worker } = {}): PdfEngine {
  const start = config.createWorker ?? createExavWorker;
  const fonts = createFontStore(config.fonts);
  return {
    renderDpr,
    async open(source, signal, password) {
      throwIfAborted(signal);
      if (!config.createWorker) {
        const why = unsupported();
        if (why) throw new PdfEngineError(why);
      }
      let early: ReturnType<typeof startEarly> | null = null;
      try {
        if (!("data" in source)) early = startEarly(start);
      } catch {
        // The session starts its own, and says why it cannot.
      }
      let file: UrlBytes;
      try {
        file = await reachOf(source, signal ?? new AbortController().signal);
        throwIfAborted(signal);
      } catch (error) {
        early?.end();
        throw error;
      }
      const lost = "ranges" in source ? source.onError : "url" in source ? (error: unknown) => console.warn("pdf: a read failed", error) : undefined;
      // Said once the document is there; it may be learnt before.
      const notInParts = writable(false);
      const inParts = writable("ranges" in file);
      const whole = () => {
        inParts.set(false);
        notInParts.set(true);
      };
      const session = createSession(early?.start ?? start, "ranges" in file ? file.ranges : file.data, lost, whole, fonts, password, config.comments, config.maxKeptPictureBytes);
      const abort = () => session.destroy();
      signal?.addEventListener("abort", abort, { once: true });
      try {
        const opened = await session.opened;
        return { ...wrap(session, opened, !("ranges" in file) && !!file.ignored, notInParts, inParts), inParts };
      } catch (error) {
        session.destroy();
        throwIfAborted(signal);
        throw error;
      } finally {
        signal?.removeEventListener("abort", abort);
      }
    },
  };
}
