import { describe, expect, it, vi } from "vitest";

import type { DocumentComment } from "../core/types.js";
import { createComments, type CommentsHost } from "./comments.js";

const comment = (page: number, n = 0): DocumentComment => ({ id: `${page}.${n}`, page, type: "Text", author: "A", date: "", text: "t", area: null, replies: [] });

function host(pages: number, per = 1) {
  const read: number[] = [];
  const shown: (string | null)[] = [];
  const h: CommentsHost = {
    pages: () => pages,
    inParts: () => false,
    comments: async (page) => {
      read.push(page);
      return Array.from({ length: per }, (_, i) => comment(page, i));
    },
    show: (n) => void shown.push(n?.id ?? null),
  };
  return { h, read, shown };
}

describe("the list of comments", () => {
  it("reads no page until followed, then each one", async () => {
    const { h, read } = host(3);
    const comments = createComments(h, 0, () => {});
    await new Promise((r) => setTimeout(r, 5));
    expect(read).toEqual([]);
    const stop = comments.controller.subscribe(() => {});
    await vi.waitFor(() => expect(comments.controller.get()).toMatchObject({ reading: false, capped: false }));
    expect(read).toEqual([1, 2, 3]);
    expect(comments.controller.get().items.map((n) => n.page)).toEqual([1, 2, 3]);
    stop();
  });

  it("of a file read in parts, reads nothing until asked, or until the file is whole", async () => {
    const { h, read } = host(2);
    let inParts = true;
    h.inParts = () => inParts;
    const comments = createComments(h, 0, () => {});
    const stop = comments.controller.subscribe(() => {});
    await new Promise((r) => setTimeout(r, 5));
    expect(read).toEqual([]);
    expect(comments.controller.get()).toMatchObject({ ask: true, items: [] });
    comments.controller.read();
    await vi.waitFor(() => expect(comments.controller.get().reading).toBe(false));
    expect(read).toEqual([1, 2]);
    expect(comments.controller.get()).toMatchObject({ asked: true });
    expect(comments.controller.get().ask).toBeUndefined();
    // The same document redrawn keeps what was asked; another one is asked anew.
    comments.restart(true);
    await vi.waitFor(() => expect(read).toEqual([1, 2, 1, 2]));
    comments.restart();
    expect(comments.controller.get()).toMatchObject({ ask: true, items: [] });
    expect(read).toEqual([1, 2, 1, 2]);
    inParts = false;
    comments.update();
    await vi.waitFor(() => expect(read).toEqual([1, 2, 1, 2, 1, 2]));
    stop();
  });

  it("stops at the most it lists, and says there are more", async () => {
    const { h, read } = host(5, 2);
    const comments = createComments(h, 3, () => {});
    comments.controller.subscribe(() => {});
    await vi.waitFor(() => expect(comments.controller.get().reading).toBe(false));
    expect(comments.controller.get().items).toHaveLength(3);
    expect(comments.controller.get().capped).toBe(true);
    expect(read).toEqual([1, 2]);
  });

  it("counts the replies in the most it lists", async () => {
    const { h } = host(1);
    const reply = { author: "B", date: "", text: "r" };
    h.comments = async () => [{ ...comment(1), replies: [reply] }, { ...comment(1, 1), replies: [reply] }];
    const comments = createComments(h, 3, () => {});
    comments.controller.subscribe(() => {});
    await vi.waitFor(() => expect(comments.controller.get().reading).toBe(false));
    expect(comments.controller.get().items.map((n) => n.replies.length)).toEqual([1, 0]);
    expect(comments.controller.get().capped).toBe(true);
  });

  it("says that there are more where the engine left some out", async () => {
    const { h, read } = host(2);
    h.cut = () => true;
    const comments = createComments(h, 0, () => {});
    comments.controller.subscribe(() => {});
    await vi.waitFor(() => expect(comments.controller.get().reading).toBe(false));
    expect(comments.controller.get().capped).toBe(true);
    // Those it has are all read.
    expect(read).toEqual([1, 2]);
  });

  it("tells the pages when it is followed, and when no more", () => {
    const { h } = host(1);
    const said: boolean[] = [];
    h.followed = (on) => void said.push(on);
    const comments = createComments(h, 0, () => {});
    expect(said).toEqual([]);
    const stop = comments.controller.subscribe(() => {});
    comments.controller.subscribe(() => {})();
    expect(said).toEqual([true]);
    stop();
    expect(said).toEqual([true, false]);
  });

  it("reads nothing for another document while no one follows", async () => {
    const { h, read } = host(2);
    const comments = createComments(h, 0, () => {});
    comments.restart();
    await new Promise((r) => setTimeout(r, 5));
    expect(read).toEqual([]);
  });

  it("opens a comment it lists, and closes; the open one is the page's to say", async () => {
    const { h, shown } = host(1);
    const comments = createComments(h, 0, () => {});
    comments.controller.subscribe(() => {});
    await vi.waitFor(() => expect(comments.controller.get().items).toHaveLength(1));
    comments.controller.open("1.0");
    comments.controller.open("9.9");
    comments.controller.open(null);
    expect(shown).toEqual(["1.0", null]);
    comments.opened("1.0");
    expect(comments.controller.get().open).toBe("1.0");
  });

  it("reads another document anew", async () => {
    const { h, read } = host(2);
    const comments = createComments(h, 0, () => {});
    comments.controller.subscribe(() => {});
    await vi.waitFor(() => expect(comments.controller.get().reading).toBe(false));
    comments.restart();
    await vi.waitFor(() => expect(comments.controller.get().reading).toBe(false));
    expect(read).toEqual([1, 2, 1, 2]);
    expect(comments.controller.get().items).toHaveLength(2);
  });
});
