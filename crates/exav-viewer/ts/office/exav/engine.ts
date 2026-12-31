/**
 * Word and PowerPoint files as the PDF view's `PdfEngine`: the pages are drawn
 * by the exav-render Office crates in a worker a document.
 */
import { throwIfAborted } from "../../core/pictures.js";
import { writable } from "../../core/store.js";
import type { DocumentComment } from "../../core/types.js";
import { PdfEngineError, renderDpr, type AskPassword, type LoadedPdf, type PdfEngine, type PdfSource } from "../../pdf/engine.js";
import { wrap } from "../../pdf/exav/engine.js";
import { createFontStore } from "../../pdf/exav/fonts.js";
import { RANKS } from "../../pdf/exav/protocol.js";
import { createSession, type Session } from "../../pdf/exav/session.js";
import { unsupported } from "../../pdf/exav/support.js";
import { pageComments, type CommentData } from "./comments.js";
import { fallbackFaces, officeFonts } from "./fonts.js";
import { DEFAULT_TIMEOUT_MS, moduleLimits, type OfficeViewOptions } from "./options.js";

/** The pages of a long Word file shown before the rest is laid out. */
export const EARLY_PAGES = 3;

export function createWordWorker(): Worker {
  return new Worker(new URL("./word.worker.js", import.meta.url), { type: "module" });
}

export function createDeckWorker(): Worker {
  return new Worker(new URL("./deck.worker.js", import.meta.url), { type: "module" });
}

/** Bytes the session may detach: what the host gave stays whole. */
async function bytesOf(source: PdfSource, signal: AbortSignal): Promise<Uint8Array> {
  if ("data" in source) return source.data.slice();
  if ("ranges" in source) return source.ranges.read(0, source.ranges.size, signal);
  const response = await fetch(source.url, { signal });
  if (!response.ok) throw new Error(`${response.status} for ${source.url}`);
  return new Uint8Array(await response.arrayBuffer());
}

/** `LoadedPdf.comments` of a Word file that has some. Each page is asked for once. */
function commentsOf(session: Session, doc: Pick<LoadedPdf, "pageSize">): NonNullable<LoadedPdf["comments"]> {
  const pages = new Map<number, Promise<DocumentComment[]>>();
  const read = async (page: number, ahead: boolean) => {
    const size = await doc.pageSize(page);
    const result = await session.request({ type: "comments", page: page - 1, rank: ahead ? RANKS.thumbnail : RANKS.data }).done;
    return result.dead ? [] : pageComments(page, result.value as unknown as CommentData[], size);
  };
  return async (page, signal) => {
    throwIfAborted(signal);
    let comments = pages.get(page);
    if (!comments) {
      // With a signal it is the list reading ahead, behind what is drawn for the view.
      comments = read(page, !!signal);
      pages.set(page, comments);
      comments.catch(() => pages.delete(page));
    }
    const here = await comments;
    throwIfAborted(signal);
    return here;
  };
}

/**
 * `early`: the first pages are given first, `LoadedPdf.more` following with all of them.
 * `onLost` hears once when an open document can no longer be drawn.
 */
export function createOfficeEngine(start: () => Worker, options: OfficeViewOptions, early = false, createWorker?: () => Worker, onLost: (error: Error) => void = () => {}): PdfEngine {
  const fonts = createFontStore(options.fonts);
  return {
    renderDpr,
    async open(source, signal, password) {
      const abortable = signal ?? new AbortController().signal;
      throwIfAborted(abortable);
      if (!createWorker) {
        const why = unsupported();
        if (why) throw new PdfEngineError(why);
      }
      const data = await bytesOf(source, abortable);
      const fallback = await fallbackFaces(fonts);
      throwIfAborted(abortable);
      // The one that opened the file, for the worker that opens it whole.
      let given: string | undefined;
      const ask: AskPassword | undefined = password && ((wrong) => (given !== undefined && !wrong ? Promise.resolve(given) : password(wrong).then((p) => (given = p))));

      const run = async (bytes: Uint8Array, pages: number | undefined, stop: AbortSignal) => {
        const session = createSession(createWorker ?? start, bytes, onLost, () => {}, undefined, ask, false, undefined, {
          open: { fallback, limits: moduleLimits(options), ...(pages !== undefined && { early: pages }) },
          supply: (needs) => officeFonts(fonts, needs),
          timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        });
        const abort = () => session.destroy();
        stop.addEventListener("abort", abort, { once: true });
        try {
          const opened = await session.opened;
          const { comments: _, ...doc } = wrap(session, opened, false, writable(false), writable(false), true);
          return {
            session,
            opened,
            doc: {
              ...doc,
              ...(opened.speakerNotes && { speakerNotes: opened.speakerNotes }),
              ...(opened.comments && { comments: commentsOf(session, doc), commentsKnown: opened.comments }),
            } satisfies LoadedPdf as LoadedPdf,
          };
        } catch (error) {
          session.destroy();
          throwIfAborted(stop);
          throw error;
        } finally {
          stop.removeEventListener("abort", abort);
        }
      };

      // The session detaches what it is given.
      const whole = early ? data.slice() : null;
      const first = await run(data, early ? EARLY_PAGES : undefined, abortable);
      if (first.opened.complete !== false) return first.doc;
      const more = writable<LoadedPdf | null | "failed">(null);
      const others = new AbortController();
      void run(whole!, undefined, others.signal).then(
        ({ doc }) => {
          if (others.signal.aborted) return doc.destroy();
          more.set(doc);
        },
        (error) => {
          if (others.signal.aborted) return;
          console.warn("office: the whole document could not be laid out", error);
          more.set("failed");
        },
      );
      return {
        ...first.doc,
        more,
        destroy() {
          first.doc.destroy();
          // Ends what is still opening; what `more` handed over is its taker's to destroy.
          others.abort();
        },
      };
    },
  };
}
