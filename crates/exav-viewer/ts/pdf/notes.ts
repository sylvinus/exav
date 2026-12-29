/**
 * The notes of a PDF's pages: a page's annotations put together as notes and
 * their replies, and the list of the whole document, read a page at a time
 * while someone follows it.
 */
import { clipRect } from "../core/highlights.js";
import { shownName } from "../core/names.js";
import { onDemand, writable } from "../core/store.js";
import type { DocumentNote, NoteReply, NotesController, NotesState, RasterRect } from "../core/types.js";
import type { NoteData } from "./exav/protocol.js";

/** The types whose text is read in their box; a FreeText shows its own text on the page. */
const WITH_BOX = new Set(["Text", "Highlight", "Underline", "Squiggly", "StrikeOut", "Stamp", "Ink", "Square", "Circle", "Polygon", "PolyLine", "Line", "Caret", "FileAttachment"]);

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

const when = (s: string | undefined): string => (s && !Number.isNaN(Date.parse(s)) ? s : "");

/** `[x, y, width, height]` in points, in fractions of a page of `size`; a note of no size keeps its corner. */
function areaOf(rect: number[] | undefined, size: { width: number; height: number }): RasterRect | null {
  if (!rect || !(size.width > 0) || !(size.height > 0)) return null;
  const [x, y, width, height] = rect as [number, number, number, number];
  const at = { x: x / size.width, y: y / size.height, width: width / size.width, height: height / size.height };
  if (at.width > 0 && at.height > 0) return clipRect(at);
  return at.x >= 0 && at.x <= 1 && at.y >= 0 && at.y <= 1 ? { ...at, width: 0, height: 0 } : null;
}

/**
 * The notes of page `page` (1-based) from its annotations, each with the
 * replies to it under it, the oldest first. A hidden one takes its replies with it.
 */
export function pageNotes(page: number, data: readonly NoteData[], size: { width: number; height: number }): DocumentNote[] {
  const byId = new Map(data.flatMap((d) => (d.id ? [[d.id, d] as const] : [])));
  const roots = new Map<NoteData, NoteData>();
  /** The note a reply hangs under, or itself. Each chain is walked once, however long the file makes it. */
  const rootOf = (d: NoteData) => {
    const path = new Set<NoteData>();
    let at = d;
    while (!roots.has(at) && !path.has(at)) {
      path.add(at);
      const up = at.replyTo ? byId.get(at.replyTo) : undefined;
      // In a loop of replies, the last one met before it closes is the note.
      if (!up || path.has(up)) break;
      at = up;
    }
    const root = roots.get(at) ?? at;
    for (const member of path) roots.set(member, root);
    return root;
  };
  const replies = new Map<NoteData, NoteData[]>();
  for (const d of data) {
    const root = rootOf(d);
    // A grouped annotation is part of its note, whose text is its own.
    if (root === d || d.grouped || d.hidden) continue;
    const list = replies.get(root);
    if (list) list.push(d);
    else replies.set(root, [d]);
  }
  const out: DocumentNote[] = [];
  for (const d of data) {
    if (d.hidden || rootOf(d) !== d) continue;
    const answers = replies.get(d) ?? [];
    const text = plain(d.contents);
    const file = d.attachment ? shownName(d.attachment.name) : undefined;
    const opens = WITH_BOX.has(d.type) ? d.type === "Text" || !!file || text !== "" || answers.length > 0 : answers.length > 0;
    if (!opens) continue;
    const dated = answers.every((r) => when(r.date));
    const ordered = dated ? [...answers].sort((a, b) => Date.parse(a.date!) - Date.parse(b.date!)) : answers;
    out.push({
      id: `${page}.${out.length}`,
      page,
      type: d.type,
      author: plain(d.author),
      date: when(d.date),
      text,
      ...(file !== undefined && { file }),
      area: areaOf(d.area, size),
      replies: ordered.map((r): NoteReply => ({ author: plain(r.author), date: when(r.date), text: plain(r.contents) || plain(r.state) })),
    });
  }
  return out;
}

export interface NotesHost {
  pages(): number;
  /** The file is read in parts, so reading every page downloads them. */
  inParts(): boolean;
  /** The notes of `page`. */
  notes(page: number, signal: AbortSignal): Promise<DocumentNote[]>;
  /** Goes to `note` and opens its box; null closes the box. */
  show(note: DocumentNote | null): void;
}

export interface Notes {
  controller: NotesController;
  /** The box was opened or closed on the page. */
  opened(id: string | null): void;
  /** The notes are read anew. `same`: the same document, so a list asked for stays asked for. */
  restart(same?: boolean): void;
  /** `inParts` may have changed. */
  update(): void;
  destroy(): void;
}

/** `max`: the most notes and replies listed; 0, all of them. */
export function createNotes(host: NotesHost, max: number, localize: NonNullable<NotesController["localize"]>): Notes {
  const store = writable<NotesState>({ items: [], open: null, reading: false, capped: false });
  let items: DocumentNote[] = [];
  let next = 1;
  /** The notes and replies listed. */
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
    store.set({ items: [...items], open, reading: reading !== null, capped, ...(held() && next <= host.pages() && { ask: true }), ...(asked && { asked: true }) });
  };

  const read = async (mine: AbortController) => {
    while (next <= host.pages() && !capped) {
      const page = next;
      let here: DocumentNote[];
      try {
        here = await host.notes(page, mine.signal);
      } catch (error) {
        if (mine.signal.aborted) return;
        console.warn("pdf: the notes of a page could not be read", error);
        here = [];
      }
      if (mine.signal.aborted) return;
      next = page + 1;
      if (!here.length) continue;
      const first = items.length === 0;
      for (const note of here) {
        const room = max > 0 ? max - count : Infinity;
        capped = room < 1 + note.replies.length;
        if (room < 1) break;
        const replies = capped ? note.replies.slice(0, room - 1) : note.replies;
        items.push({ ...note, replies });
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
      start();
      return () => {
        followed = false;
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
        const note = items.find((n) => n.id === id);
        if (note) host.show(note);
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
