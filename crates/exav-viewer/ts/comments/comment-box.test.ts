import { afterEach, describe, expect, it, vi } from "vitest";

import { builtinTranslate, loadLanguage } from "../core/messages.js";
import type { DocumentComment } from "../core/types.js";
import { createCommentLayer, type CommentLayer } from "./comment-box.js";

const comments: DocumentComment[] = [
  {
    id: "1.0",
    page: 1,
    type: "Text",
    author: "Ada",
    date: "2026-01-02T10:00:00Z",
    text: "<b>not markup</b>",
    area: { x: 0.1, y: 0.1, width: 0.05, height: 0.05 },
    replies: [{ author: "Bob", date: "", text: "agreed" }],
  },
  { id: "1.1", page: 1, type: "Highlight", author: "", date: "", text: "why", resolved: true, area: { x: 0.5, y: 0.5, width: 0.4, height: 0.1 }, replies: [] },
];

const layers: CommentLayer[] = [];
afterEach(() => {
  layers.splice(0).forEach((l) => l.destroy());
  document.body.replaceChildren();
});

async function make() {
  const root = document.createElement("div");
  const scroller = document.createElement("div");
  scroller.tabIndex = 0;
  const content = document.createElement("div");
  const page = document.createElement("div");
  page.className = "exav-viewer-pdf-page";
  page.dataset.page = "0";
  page.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1000, height: 1000 }) as DOMRect;
  const outside = document.createElement("button");
  content.append(page);
  scroller.append(content);
  root.append(scroller);
  document.body.append(root, outside);
  const opened: (string | null)[] = [];
  const layer = createCommentLayer({ content, root, scroller, page: () => page, comments: async () => comments, opened: (id) => opened.push(id) });
  layers.push(layer);
  const remove = layer.addPage(1, page);
  await vi.waitFor(() => expect(page.querySelectorAll(".exav-viewer-pdf-comment")).toHaveLength(2));
  const [sticky, highlight] = [...page.querySelectorAll<HTMLButtonElement>(".exav-viewer-pdf-comment")] as [HTMLButtonElement, HTMLButtonElement];
  const box = () => content.querySelector<HTMLElement>(".exav-viewer-comment-box");
  const press = (on: Element) => on.dispatchEvent(new MouseEvent("pointerdown", { bubbles: true, composed: true }));
  return { layer, root, scroller, content, page, outside, opened, remove, sticky, highlight, box, press };
}

describe("the comments on a page", () => {
  it("name their control after the author, and say it opens a box", async () => {
    const { sticky, highlight } = await make();
    expect(sticky.getAttribute("aria-label")).toBe("Comment by Ada");
    expect(highlight.getAttribute("aria-label")).toBe("Comment");
    expect(sticky.getAttribute("aria-haspopup")).toBe("dialog");
    expect(sticky.getAttribute("aria-expanded")).toBe("false");
    // Only an icon takes the pointer.
    expect(sticky.classList.contains("exav-viewer-pdf-comment-icon")).toBe(true);
    expect(highlight.classList.contains("exav-viewer-pdf-comment-icon")).toBe(false);
  });

  it("open a box with the author, the text as text and the replies, focused", async () => {
    const { sticky, box, opened } = await make();
    sticky.focus();
    sticky.click();
    expect(box()!.getAttribute("role")).toBe("dialog");
    expect(box()!.textContent).toContain("Ada");
    expect(box()!.textContent).toContain("<b>not markup</b>");
    expect(box()!.querySelector("b")).toBeNull();
    expect(box()!.querySelector(".exav-viewer-comment-reply")!.textContent).toContain("agreed");
    expect(box()!.querySelector("time")!.dateTime).toBe("2026-01-02T10:00:00Z");
    expect(document.activeElement).toBe(box());
    expect(sticky.getAttribute("aria-expanded")).toBe("true");
    expect(opened.at(-1)).toBe("1.0");
    sticky.click();
    expect(box()).toBeNull();
    expect(sticky.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(sticky);
  });

  it("say in the box that they are resolved, and nothing of one that is not", async () => {
    const { sticky, highlight, box } = await make();
    highlight.click();
    expect(box()!.querySelector(".exav-viewer-comment-head")!.textContent).toBe("Resolved");
    sticky.click();
    expect(box()!.textContent).toContain("Ada");
    expect(box()!.textContent).not.toContain("Resolved");
  });

  it("close on Escape, which goes no further, and give the focus back", async () => {
    const { sticky, box, opened } = await make();
    let beyond = 0;
    const count = () => beyond++;
    document.addEventListener("keydown", count);
    sticky.focus();
    sticky.click();
    const escape = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    box()!.dispatchEvent(escape);
    document.removeEventListener("keydown", count);
    expect(box()).toBeNull();
    expect(escape.defaultPrevented).toBe(true);
    expect(beyond).toBe(0);
    expect(document.activeElement).toBe(sticky);
    expect(opened.at(-1)).toBeNull();
  });

  it("close on a press elsewhere, not on one in the box or on its control", async () => {
    const { sticky, box, press, outside } = await make();
    sticky.click();
    press(box()!);
    press(sticky);
    expect(box()).not.toBeNull();
    press(outside);
    expect(box()).toBeNull();
  });

  it("open a markup's comment on a click in its area, not at the end of a selection", async () => {
    const { page, box } = await make();
    const at = (x: number, y: number) => page.dispatchEvent(new MouseEvent("click", { clientX: x, clientY: y, bubbles: true, cancelable: true }));
    at(100, 900);
    expect(box()).toBeNull();
    const selection = vi.spyOn(document, "getSelection").mockReturnValue({ isCollapsed: false } as Selection);
    at(600, 550);
    expect(box()).toBeNull();
    selection.mockRestore();
    at(600, 550);
    expect(box()!.textContent).toContain("why");
  });

  it("go with their page, and are said in the language given", async () => {
    await loadLanguage("fr");
    const { layer, sticky, page, box, remove, outside, opened } = await make();
    sticky.click();
    outside.focus();
    layer.localize(builtinTranslate("fr"), "fr");
    // The box is said again where it is: it neither takes the focus nor closes.
    expect(document.activeElement).toBe(outside);
    expect(opened).toEqual(["1.0"]);
    expect(sticky.getAttribute("aria-label")).toBe(builtinTranslate("fr")("comment_by", { author: "Ada" }));
    expect(box()!.getAttribute("aria-label")).toBe(sticky.getAttribute("aria-label"));
    remove();
    expect(page.querySelector(".exav-viewer-pdf-comment")).toBeNull();
  });
});
