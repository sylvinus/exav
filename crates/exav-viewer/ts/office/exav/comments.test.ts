import { afterEach, describe, expect, it, vi } from "vitest";

import type { DocumentComment } from "../../core/types.js";
import { createCommentLayer, type CommentLayer } from "../../comments/comment-box.js";
import { createComments } from "../../comments/comments.js";
import { pageComments, type CommentData } from "./comments.js";

const size = { width: 200, height: 100 };
const DATA: CommentData[] = [
  {
    author: "Ada",
    date: "2026-01-02T10:00:00",
    text: "<b>not markup</b>\nsecond\u202E",
    area: [20, 10, 40, 10],
    replies: [
      { author: "Cy", date: "2026-01-05T10:00:00", text: "later" },
      { author: "Bob", date: "not a date", text: "agreed" },
    ],
  },
  { author: "", date: "", text: "nowhere", resolved: true, replies: [] },
];

describe("the comments of a Word page", () => {
  it("are as the module says them, with the replies in the order of the file", () => {
    const [first, second] = pageComments(3, DATA, size);
    expect(first).toEqual({
      id: "3.0",
      page: 3,
      type: "Comment",
      author: "Ada",
      date: "2026-01-02T10:00:00",
      text: "<b>not markup</b>\nsecond\uFFFD",
      area: { x: 0.1, y: 0.1, width: expect.closeTo(0.2), height: expect.closeTo(0.1) },
      replies: [
        { author: "Cy", date: "2026-01-05T10:00:00", text: "later" },
        { author: "Bob", date: "", text: "agreed" },
      ],
    });
    expect(second).toMatchObject({ id: "3.1", area: null, resolved: true });
  });
});

const made: CommentLayer[] = [];
afterEach(() => {
  made.splice(0).forEach((l) => l.destroy());
  document.body.replaceChildren();
});

/** A page of a Word file with the list and the box, joined as the view joins them. */
function view() {
  const root = document.createElement("div");
  const scroller = document.createElement("div");
  scroller.tabIndex = 0;
  const content = document.createElement("div");
  const page = document.createElement("div");
  page.className = "exav-viewer-pdf-page";
  page.dataset.page = "0";
  page.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1000, height: 1000 }) as DOMRect;
  content.append(page);
  scroller.append(content);
  root.append(scroller);
  document.body.append(root);
  const read = vi.fn(async (): Promise<DocumentComment[]> => pageComments(1, DATA, size));
  const layer = createCommentLayer({ content, root, scroller, page: () => page, comments: read, hidden: true, opened: (id) => comments.opened(id) });
  made.push(layer);
  const comments = createComments({ pages: () => 1, inParts: () => false, comments: read, show: (n) => layer.show(n), followed: (on) => layer.reveal(on) }, 0, () => {});
  layer.addPage(1, page);
  const controls = () => [...page.querySelectorAll<HTMLButtonElement>(".exav-viewer-pdf-comment")];
  const box = () => content.querySelector<HTMLElement>(".exav-viewer-comment-box");
  const click = () => page.dispatchEvent(new MouseEvent("click", { clientX: 200, clientY: 150, bubbles: true, cancelable: true }));
  return { page, scroller, read, comments, controls, box, click };
}

describe("the comments of a Word file on its pages", () => {
  it("are not asked for, and nothing is on the page, until the list is followed", async () => {
    const { page, read, comments, controls, box, click } = view();
    await new Promise((r) => setTimeout(r, 5));
    expect(read).not.toHaveBeenCalled();
    expect(controls()).toEqual([]);
    comments.controller.subscribe(() => {});
    // The one with a place on the page.
    await vi.waitFor(() => expect(controls()).toHaveLength(1));
    expect(controls()[0]!.classList.contains("exav-viewer-pdf-comment-words")).toBe(true);
    expect(page.querySelector<HTMLElement>(".exav-viewer-pdf-comments")!.hidden).toBe(false);
    click();
    expect(box()!.textContent).toContain("<b>not markup</b>");
  });

  it("open from the list with their replies, and go when no one follows it", async () => {
    const { page, scroller, comments, controls, box, click } = view();
    const stop = comments.controller.subscribe(() => {});
    await vi.waitFor(() => expect(comments.controller.get().items).toHaveLength(2));
    await vi.waitFor(() => expect(controls()).toHaveLength(1));
    controls()[0]!.focus();
    comments.controller.open("1.0");
    expect([...box()!.querySelectorAll(".exav-viewer-comment-reply")].map((r) => r.textContent)).toEqual([expect.stringContaining("later"), expect.stringContaining("agreed")]);
    expect(comments.controller.get().open).toBe("1.0");
    stop();
    expect(box()).toBeNull();
    expect(page.querySelector<HTMLElement>(".exav-viewer-pdf-comments")!.hidden).toBe(true);
    // Its control is hidden: the focus is not left on it.
    expect(document.activeElement).toBe(scroller);
    click();
    expect(box()).toBeNull();
  });
});
