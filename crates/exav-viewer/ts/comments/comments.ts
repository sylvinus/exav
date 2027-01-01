/**
 * The comments of a PDF or a Word file: what puts one together, and the list of
 * the whole document, read a page at a time while someone follows it.
 */
import { clipRect } from "../core/highlights.js";
import { shownName } from "../core/names.js";
import { onDemand, writable } from "../core/store.js";
import type { DocumentComment, CommentsController, CommentsState, RasterRect } from "../core/types.js";

/** `maxComments` when the plugin gives none. */
export const DEFAULT_MAX_COMMENTS = 10_000;

/** How often, at most, the list is published while pages are read, in ms: each time carries the whole list. */
const PUBLISH_MS = 500;

/** A text of the file as it is shown: its line breaks, and no character that hides another. */
export function plain(s: string | undefined): string {
  return (s ?? "")
    .split(/\r\n|\r|\n|\u2028|\u2029/)
    .map((line) => shownName(line.replace(/\t/g, " ")))
    .join("\n")
    .trim();
}

/** A date of the file, or "" when it is none. */
export const when = (s: string | undefined): string => (s && !Number.isNaN(Date.parse(s)) ? s : "");

/** `[x, y, width, height]` in points, in fractions of a page of `size`; a comment of no size keeps its corner. */
export function areaOf(rect: number[] | undefined, size: { width: number; height: number }): RasterRect | null {
  if (!rect || !(size.width > 0) || !(size.height > 0)) return null;
  const [x, y, width, height] = rect as [number, number, number, number];
  const at = { x: x / size.width, y: y / size.height, width: width / size.width, height: height / size.height };
  if (at.width > 0 && at.height > 0) return clipRect(at);
  return at.x >= 0 && at.x <= 1 && at.y >= 0 && at.y <= 1 ? { ...at, width: 0, height: 0 } : null;
}

export interface CommentsHost {
  pages(): number;
  /** The file is read in parts, so reading every page downloads them. */
  inParts(): boolean;
  /** The comments of `page`. */
  comments(page: number, signal: AbortSignal): Promise<DocumentComment[]>;
  /** The engine itself leaves comments out. */
  cut?(): boolean;
  /** Goes to `comment` and opens its box; null closes the box. */
  show(comment: DocumentComment | null): void;
  /** Someone follows the list, or no one does any more. */
  followed?(on: boolean): void;
}

export interface Comments {
  controller: CommentsController;
  /** The box was opened or closed on the page. */
  opened(id: string | null): void;
  /** The comments are read anew. `same`: the same document, so a list asked for stays asked for. */
  restart(same?: boolean): void;
  /** `inParts` may have changed. */
  update(): void;
  destroy(): void;
}

/** `max`: the most comments and replies listed; 0, all of them. */
export function createComments(host: CommentsHost, max: number, localize: NonNullable<CommentsController["localize"]>): Comments {
  const store = writable<CommentsState>({ items: [], open: null, reading: false, capped: false });
  let items: DocumentComment[] = [];
  let next = 1;
  /** The comments and replies listed. */
  let count = 0;
  let capped = false;
  let open: string | null = null;
  let reading: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let followed = false;
  /** `read` was called: what a file read in parts waits for. */
  let asked = false;
  /** Nothing is read until `read` is called. */
  const held = () => !asked && host.inParts();

  const publish = () => {
    clearTimeout(timer);
    timer = undefined;
    store.set({ items: [...items], open, reading: reading !== null, capped: capped || (host.cut?.() ?? false), ...(held() && next <= host.pages() && { ask: true }), ...(asked && { asked: true }) });
  };

  const read = async (mine: AbortController) => {
    while (next <= host.pages() && !capped) {
      const page = next;
      let here: DocumentComment[];
      try {
        here = await host.comments(page, mine.signal);
      } catch (error) {
        if (mine.signal.aborted) return;
        console.warn("comments: those of a page could not be read", error);
        here = [];
      }
      if (mine.signal.aborted) return;
      next = page + 1;
      if (!here.length) continue;
      const first = items.length === 0;
      for (const comment of here) {
        const room = max > 0 ? max - count : Infinity;
        capped = room < 1 + comment.replies.length;
        if (room < 1) break;
        const replies = capped ? comment.replies.slice(0, room - 1) : comment.replies;
        items.push({ ...comment, replies });
        count += 1 + replies.length;
        if (capped) break;
      }
      if (first) publish();
      else timer ??= setTimeout(publish, PUBLISH_MS);
    }
    reading = null;
    publish();
  };

  const stop = () => {
    reading?.abort();
    reading = null;
    clearTimeout(timer);
    timer = undefined;
  };

  const start = () => {
    if (reading || !followed || held() || capped || next > host.pages()) return;
    reading = new AbortController();
    void read(reading);
    publish();
  };

  const followedStore = onDemand(store, {
    start() {
      followed = true;
      host.followed?.(true);
      start();
      return () => {
        followed = false;
        host.followed?.(false);
        stop();
        publish();
      };
    },
    once() {},
  });
  publish();

  return {
    controller: {
      get: followedStore.get,
      subscribe: followedStore.subscribe,
      open(id) {
        if (id === null) return host.show(null);
        const comment = items.find((n) => n.id === id);
        if (comment) host.show(comment);
      },
      read() {
        if (asked) return;
        asked = true;
        start();
        publish();
      },
      localize,
    },
    opened(id) {
      open = id;
      publish();
    },
    update() {
      start();
      publish();
    },
    restart(same = false) {
      stop();
      if (!same) asked = false;
      items = [];
      next = 1;
      count = 0;
      capped = false;
      open = null;
      publish();
      start();
    },
    destroy() {
      stop();
    },
  };
}
