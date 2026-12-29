import { describe, expect, it, vi } from "vitest";

import type { DocumentNote } from "../core/types.js";
import type { NoteData } from "./exav/protocol.js";
import { createNotes, pageNotes, type NotesHost } from "./notes.js";

const size = { width: 200, height: 100 };
const data = (d: Partial<NoteData>): NoteData => ({ type: "Text", area: [20, 10, 20, 10], ...d }) as NoteData;

describe("the notes of a page", () => {
  it("hang the replies under their note, the oldest first, and leave out what is grouped or hidden", () => {
    const notes = pageNotes(
      3,
      [
        data({ id: "a", author: "A", contents: "first\r\nsecond\u202E", date: "2026-01-02T00:00:00Z" }),
        data({ id: "c", replyTo: "b", contents: "to the reply", date: "2026-01-04T00:00:00Z" }),
        data({ id: "b", replyTo: "a", contents: "reply", date: "2026-01-03T00:00:00Z" }),
        data({ id: "g", replyTo: "a", grouped: true, contents: "grouped" }),
        data({ id: "h", hidden: true, contents: "of a layer that is off" }),
        data({ replyTo: "h", contents: "to one that is hidden" }),
      ],
      size,
    );
    expect(notes).toHaveLength(1);
    expect(notes[0]).toMatchObject({ id: "3.0", page: 3, author: "A", text: "first\nsecond\uFFFD", area: { x: 0.1, y: 0.1, width: expect.closeTo(0.1), height: expect.closeTo(0.1) } });
    expect(notes[0]!.replies.map((r) => r.text)).toEqual(["reply", "to the reply"]);
  });

  it("hang a reply to a grouped annotation under the note of the group", () => {
    const notes = pageNotes(1, [data({ id: "a", contents: "note" }), data({ id: "g", replyTo: "a", grouped: true }), data({ replyTo: "g", contents: "reply" })], size);
    expect(notes.map((n) => n.replies.map((r) => r.text))).toEqual([["reply"]]);
  });

  it("open a sticky note always, a markup with text, and other types with replies", () => {
    const types = (list: NoteData[]) => pageNotes(1, list, size).map((n) => n.type);
    expect(types([data({ type: "Text" }), data({ type: "Highlight" }), data({ type: "Highlight", contents: "why" })])).toEqual(["Text", "Highlight"]);
    expect(types([data({ type: "FreeText", contents: "shown on the page" })])).toEqual([]);
    expect(types([data({ type: "FreeText", id: "f" }), data({ replyTo: "f", contents: "reply" })])).toEqual(["FreeText"]);
  });

  it("end where notes reply to each other", () => {
    expect(() => pageNotes(1, [data({ id: "a", replyTo: "b" }), data({ id: "b", replyTo: "a" })], size)).not.toThrow();
  });
});

const note = (page: number, n = 0): DocumentNote => ({ id: `${page}.${n}`, page, type: "Text", author: "A", date: "", text: "t", area: null, replies: [] });

function host(pages: number, per = 1) {
  const read: number[] = [];
  const shown: (string | null)[] = [];
  const h: NotesHost = {
    pages: () => pages,
    inParts: () => false,
    notes: async (page) => {
      read.push(page);
      return Array.from({ length: per }, (_, i) => note(page, i));
    },
    show: (n) => void shown.push(n?.id ?? null),
  };
  return { h, read, shown };
}

describe("the list of notes", () => {
  it("reads no page until followed, then each one", async () => {
    const { h, read } = host(3);
    const notes = createNotes(h, 0, () => {});
    await new Promise((r) => setTimeout(r, 5));
    expect(read).toEqual([]);
    const stop = notes.controller.subscribe(() => {});
    await vi.waitFor(() => expect(notes.controller.get()).toMatchObject({ reading: false, capped: false }));
    expect(read).toEqual([1, 2, 3]);
    expect(notes.controller.get().items.map((n) => n.page)).toEqual([1, 2, 3]);
    stop();
  });

  it("of a file read in parts, reads nothing until asked, or until the file is whole", async () => {
    const { h, read } = host(2);
    let inParts = true;
    h.inParts = () => inParts;
    const notes = createNotes(h, 0, () => {});
    const stop = notes.controller.subscribe(() => {});
    await new Promise((r) => setTimeout(r, 5));
    expect(read).toEqual([]);
    expect(notes.controller.get()).toMatchObject({ ask: true, items: [] });
    notes.controller.read();
    await vi.waitFor(() => expect(notes.controller.get().reading).toBe(false));
    expect(read).toEqual([1, 2]);
    expect(notes.controller.get()).toMatchObject({ asked: true });
    expect(notes.controller.get().ask).toBeUndefined();
    // The same document redrawn keeps what was asked; another one is asked anew.
    notes.restart(true);
    await vi.waitFor(() => expect(read).toEqual([1, 2, 1, 2]));
    notes.restart();
    expect(notes.controller.get()).toMatchObject({ ask: true, items: [] });
    expect(read).toEqual([1, 2, 1, 2]);
    inParts = false;
    notes.update();
    await vi.waitFor(() => expect(read).toEqual([1, 2, 1, 2, 1, 2]));
    stop();
  });

  it("stops at the most it lists, and says there are more", async () => {
    const { h, read } = host(5, 2);
    const notes = createNotes(h, 3, () => {});
    notes.controller.subscribe(() => {});
    await vi.waitFor(() => expect(notes.controller.get().reading).toBe(false));
    expect(notes.controller.get().items).toHaveLength(3);
    expect(notes.controller.get().capped).toBe(true);
    expect(read).toEqual([1, 2]);
  });

  it("counts the replies in the most it lists", async () => {
    const { h } = host(1);
    const reply = { author: "B", date: "", text: "r" };
    h.notes = async () => [{ ...note(1), replies: [reply] }, { ...note(1, 1), replies: [reply] }];
    const notes = createNotes(h, 3, () => {});
    notes.controller.subscribe(() => {});
    await vi.waitFor(() => expect(notes.controller.get().reading).toBe(false));
    expect(notes.controller.get().items.map((n) => n.replies.length)).toEqual([1, 0]);
    expect(notes.controller.get().capped).toBe(true);
  });

  it("reads nothing for another document while no one follows", async () => {
    const { h, read } = host(2);
    const notes = createNotes(h, 0, () => {});
    notes.restart();
    await new Promise((r) => setTimeout(r, 5));
    expect(read).toEqual([]);
  });

  it("opens a note it lists, and closes; the open one is the page's to say", async () => {
    const { h, shown } = host(1);
    const notes = createNotes(h, 0, () => {});
    notes.controller.subscribe(() => {});
    await vi.waitFor(() => expect(notes.controller.get().items).toHaveLength(1));
    notes.controller.open("1.0");
    notes.controller.open("9.9");
    notes.controller.open(null);
    expect(shown).toEqual(["1.0", null]);
    notes.opened("1.0");
    expect(notes.controller.get().open).toBe("1.0");
  });

  it("reads another document anew", async () => {
    const { h, read } = host(2);
    const notes = createNotes(h, 0, () => {});
    notes.controller.subscribe(() => {});
    await vi.waitFor(() => expect(notes.controller.get().reading).toBe(false));
    notes.restart();
    await vi.waitFor(() => expect(notes.controller.get().reading).toBe(false));
    expect(read).toEqual([1, 2, 1, 2]);
    expect(notes.controller.get().items).toHaveLength(2);
  });
});
