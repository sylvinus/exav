/**
 * The find of a PDF's pages: they are read one at a time, the page in view
 * first and then the nearest ones, and what each holds is added as it comes.
 */
import { MAX_FIND_QUERY } from "../core/highlights.js";
import { writable } from "../core/store.js";
import type { FindController, FindState, RasterRect } from "../core/types.js";
import type { PageArea } from "./engine.js";

/** How often, at most, the count and the marks are published while pages are read, in ms. */
const PUBLISH_MS = 100;

/** The matches of each page that has some (1-based): a match is its boxes. */
export type FindMatches = ReadonlyMap<number, readonly (readonly PageArea[])[]>;

export interface FindMark {
  page: number;
  index: number;
}

export interface FindHost {
  /** The pages in the order they are to be read: the one in view first. */
  order(): number[];
  /** The matches on `page`, in reading order. */
  findOnPage(page: number, query: string, signal: AbortSignal): Promise<PageArea[][]>;
  mark(matches: FindMatches, current: FindMark | null): void;
  reveal(page: number, area: RasterRect | null): void;
}

export interface Find {
  controller: FindController;
  /** Another document, or other layers: the query is looked for again. `stay`: the view does not move. */
  restart(stay?: boolean): void;
  destroy(): void;
}

/** The box around `rects`, or null when there are none. */
export function union(rects: readonly RasterRect[]): RasterRect | null {
  if (rects.length === 0) return null;
  const x = Math.min(...rects.map((r) => r.x));
  const y = Math.min(...rects.map((r) => r.y));
  return { x, y, width: Math.max(...rects.map((r) => r.x + r.width)) - x, height: Math.max(...rects.map((r) => r.y + r.height)) - y };
}

/** `maxHits`: the most matches looked for; 0, all of them. */
export function createFind(host: FindHost, maxHits: number): Find {
  const store = writable<FindState>({ query: "", count: 0, current: -1, capped: false, searching: false });
  const matches = new Map<number, PageArea[][]>();
  let query = "";
  let current: FindMark | null = null;
  let count = 0;
  let capped = false;
  let searching = false;
  /** A step asked for past the matches found so far, taken once there is one to go to, or at the end. */
  let waiting: 1 | -1 | 0 = 0;
  let reading: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  /** The pages with matches, in the document's order. */
  const found = () => [...matches.keys()].sort((a, b) => a - b);

  /** The current match among all found so far, or -1. */
  const position = () => {
    if (!current) return -1;
    let before = 0;
    for (const page of found()) {
      if (page === current.page) return before + current.index;
      before += matches.get(page)!.length;
    }
    return -1;
  };

  const publish = () => {
    clearTimeout(timer);
    timer = undefined;
    host.mark(matches, current);
    store.set({ query, count, current: position(), capped, searching });
  };
  const publishSoon = () => {
    timer ??= setTimeout(publish, PUBLISH_MS);
  };

  const reveal = () => {
    if (current) host.reveal(current.page, union(matches.get(current.page)![current.index]!));
  };

  const read = async (mine: AbortController, stay: boolean) => {
    for (const page of host.order()) {
      let here: PageArea[][];
      try {
        here = await host.findOnPage(page, query, mine.signal);
      } catch (error) {
        if (mine.signal.aborted) return;
        console.warn("pdf: the text of a page could not be searched", error);
        continue;
      }
      if (mine.signal.aborted) return;
      if (here.length === 0) continue;
      const room = maxHits > 0 ? maxHits - count : Infinity;
      if (here.length > room) capped = true;
      const taken = here.slice(0, room);
      if (taken.length) {
        matches.set(page, taken);
        count += taken.length;
      }
      if (!current && taken.length) {
        current = { page, index: 0 };
        publish();
        if (!stay) reveal();
      } else if (waiting) go(waiting);
      else publishSoon();
      if (capped) break;
    }
    searching = false;
    if (waiting) go(waiting);
    else publish();
  };

  const stop = () => {
    reading?.abort();
    reading = null;
    matches.clear();
    current = null;
    count = 0;
    waiting = 0;
    capped = searching = false;
  };

  const start = (stay = false) => {
    stop();
    if (query.trim() !== "") {
      reading = new AbortController();
      searching = true;
      void read(reading, stay);
    }
    publish();
  };

  /** `by` matches on from the current one, round them all once every page is read. */
  const go = (by: 1 | -1) => {
    if (count === 0) return;
    const at = position();
    const past = at >= 0 && (at + by < 0 || at + by >= count);
    waiting = past && searching ? by : 0;
    if (waiting) return publishSoon();
    let n = at < 0 ? 0 : (at + by + count) % count;
    for (const page of found()) {
      const length = matches.get(page)!.length;
      if (n < length) {
        current = { page, index: n };
        break;
      }
      n -= length;
    }
    publish();
    reveal();
  };

  return {
    controller: {
      ...store,
      setQuery(next) {
        const wanted = next.slice(0, MAX_FIND_QUERY);
        if (wanted === query) return;
        query = wanted;
        start();
      },
      next: () => go(1),
      prev: () => go(-1),
    },
    restart: start,
    destroy() {
      stop();
      clearTimeout(timer);
    },
  };
}
