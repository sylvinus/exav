import { describe, expect, it, vi } from "vitest";

import { createFind, type FindHost, type FindMark, type FindMatches } from "./find.js";

const hit = (n: number) => ({ x: n / 100, y: 0.5, width: 0.01, height: 0.01 });

/** A document whose page `n` holds `perPage[n - 1]` matches, read in the order 3, 4, 2, 1. */
function setup(perPage: number[], maxHits = 0) {
  const asked: number[] = [];
  const revealed: number[] = [];
  const signals: AbortSignal[] = [];
  let marked: { matches: FindMatches; current: FindMark | null } | null = null;
  let release: () => void = () => {};
  let held = false;
  const host: FindHost = {
    order: () => [3, 4, 2, 1].filter((p) => p <= perPage.length),
    async findOnPage(page, _query, signal) {
      asked.push(page);
      signals.push(signal);
      if (held) await new Promise<void>((resolve) => (release = resolve));
      return Array.from({ length: perPage[page - 1]! }, (_, i) => [hit(i)]);
    },
    mark: (matches, current) => (marked = { matches, current }),
    reveal: (page) => void revealed.push(page),
  };
  const find = createFind(host, maxHits);
  const state = () => find.controller.get();
  const settled = () => vi.waitFor(() => expect(state().searching).toBe(false));
  return { find, state, settled, asked, revealed, signals, marked: () => marked!, hold: () => (held = true), release: () => release() };
}

describe("a PDF's find", () => {
  it("reads the pages in the host's order, goes to the first match read, and counts in the document's order", async () => {
    const t = setup([2, 1, 0, 3]);
    t.find.controller.setQuery("a");
    await t.settled();
    expect(t.asked).toEqual([3, 4, 2, 1]);
    // Page 4 was the first read with a match; 2 (page 1) and 1 (page 2) come before it.
    expect(t.state()).toMatchObject({ count: 6, current: 3, capped: false });
    expect(t.revealed).toEqual([4]);
    expect(t.marked().current).toEqual({ page: 4, index: 0 });
  });

  it("looks again without moving the view when asked to stay", async () => {
    const t = setup([1]);
    t.find.controller.setQuery("a");
    await t.settled();
    t.find.restart(true);
    await t.settled();
    expect([t.asked, t.revealed, t.state().count]).toEqual([[1, 1], [1], 1]);
  });

  it("goes round the matches, forwards and back", async () => {
    const t = setup([1, 0, 1]);
    t.find.controller.setQuery("a");
    await t.settled();
    expect(t.state().current).toBe(1);
    t.find.controller.next();
    expect([t.state().current, t.revealed.at(-1)]).toEqual([0, 1]);
    t.find.controller.prev();
    expect([t.state().current, t.revealed.at(-1)]).toEqual([1, 3]);
  });

  it("keeps a step past the matches found so far until a page has one, or until all are read", async () => {
    const t = setup([1, 0, 1, 1]);
    t.hold();
    const read = async (page: number) => {
      await vi.waitFor(() => expect(t.asked.at(-1)).toBe(page));
      t.release();
    };
    t.find.controller.setQuery("a");
    await read(3);
    await vi.waitFor(() => expect(t.revealed).toEqual([3]));
    t.find.controller.next();
    expect([t.state().current, t.revealed]).toEqual([0, [3]]);
    await read(4);
    await vi.waitFor(() => expect(t.revealed).toEqual([3, 4]));
    // No page follows the last: round to the first, which is read last.
    t.find.controller.next();
    await read(2);
    await read(1);
    await t.settled();
    expect([t.state().count, t.state().current, t.revealed]).toEqual([3, 0, [3, 4, 1]]);
  });

  it("stops at the most matches looked for, and says there are more", async () => {
    const t = setup([1, 1, 2, 2], 3);
    t.find.controller.setQuery("a");
    await t.settled();
    expect(t.state()).toMatchObject({ count: 3, capped: true });
    expect(t.asked).toEqual([3, 4]);
  });

  it("stops reading and clears the marks when the query is emptied", async () => {
    const t = setup([1, 1, 1, 1]);
    t.hold();
    t.find.controller.setQuery("a");
    expect(t.state().searching).toBe(true);
    t.find.controller.setQuery("");
    expect(t.signals[0]!.aborted).toBe(true);
    t.release();
    await Promise.resolve();
    await Promise.resolve();
    expect(t.asked).toEqual([3]);
    expect(t.state()).toMatchObject({ count: 0, searching: false });
    expect(t.marked().matches.size).toBe(0);
  });
});
