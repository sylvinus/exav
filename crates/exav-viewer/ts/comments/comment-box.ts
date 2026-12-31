/**
 * The comments on the pages of a PDF or a Word file: a control over each one's
 * place, and the small box beside it with its author, date and text. Every
 * string of the file is set as text.
 */
import { builtinTranslate, type Translate } from "../core/messages.js";
import type { DocumentComment, CommentReply, RasterRect } from "../core/types.js";

/** The comments whose control takes the pointer: an icon of their own. The others lie over text, which stays selectable. */
const ICONS = new Set(["Text", "FileAttachment"]);
/** Between a comment and its box, in px. */
const GAP = 8;

export interface CommentLayerHost {
  /** What holds the pages and scrolls with them: the box goes in it. */
  content: HTMLElement;
  root: HTMLElement;
  scroller: HTMLElement;
  page(page: number): HTMLElement | undefined;
  comments(page: number): Promise<DocumentComment[]>;
  /** The most controls of a page; 0, all of them. */
  max?: number;
  /** The pages have no controls, and their comments are not asked for, until `reveal`. */
  hidden?: boolean;
  /** The box opened on a comment, or closed. */
  opened(id: string | null): void;
}

export interface CommentLayer {
  /** The controls of a page near the view; returns what removes them. */
  addPage(page: number, box: HTMLElement): () => void;
  /** Opens the box of `comment`, or closes it. */
  show(comment: DocumentComment | null): void;
  /** Of `hidden` comments: shows their controls, or hides them again and closes the box. */
  reveal(on: boolean): void;
  /** After the pages changed size. */
  place(): void;
  localize(t: Translate, locale?: string): void;
  destroy(): void;
}

export function createCommentLayer(host: CommentLayerHost): CommentLayer {
  const { content, root, scroller } = host;
  const doc = root.ownerDocument;
  let t: Translate = builtinTranslate();
  let locale: string | undefined;
  /** The comments of the pages that have controls. */
  const loaded = new Map<number, DocumentComment[]>();
  let open: { comment: DocumentComment; box: HTMLDivElement; from: HTMLElement | null } | null = null;
  let revealed = !host.hidden;
  /** The layers of the pages near the view, with what fills each. */
  const layers = new Map<HTMLElement, () => void>();

  const name = (n: DocumentComment) => (n.author ? t("comment_by", { author: n.author }) : t("comment"));

  const date = (iso: string): HTMLTimeElement | null => {
    if (!iso) return null;
    let text: string;
    try {
      text = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(new Date(iso));
    } catch {
      return null;
    }
    const time = doc.createElement("time");
    time.dateTime = iso;
    time.textContent = text;
    return time;
  };

  const element = (tag: string, className: string, text?: string) => {
    const el = doc.createElement(tag);
    el.className = className;
    if (text !== undefined) {
      el.textContent = text;
      el.dir = "auto";
    }
    return el;
  };

  const part = (className: string, n: CommentReply, { file, resolved }: Pick<DocumentComment, "file" | "resolved"> = {}) => {
    const el = element("div", className);
    const head = element("p", "exav-viewer-comment-head");
    if (n.author) head.append(element("strong", "exav-viewer-comment-author", n.author));
    const time = date(n.date);
    if (time) head.append(time);
    if (resolved) head.append(element("span", "exav-viewer-comment-resolved", t("comment_resolved")));
    if (head.childNodes.length) el.append(head);
    if (n.text) el.append(element("p", "exav-viewer-comment-text", n.text));
    if (file !== undefined) el.append(element("p", "exav-viewer-comment-file", t("comment_file", { name: file })));
    return el;
  };

  const write = (box: HTMLElement, comment: DocumentComment) => {
    box.setAttribute("aria-label", name(comment));
    box.replaceChildren(part("exav-viewer-comment", comment, comment), ...comment.replies.map((r) => part("exav-viewer-comment exav-viewer-comment-reply", r)));
  };

  const controls = () => content.querySelectorAll<HTMLButtonElement>(".exav-viewer-pdf-comment");
  const mark = () => {
    for (const b of controls()) b.setAttribute("aria-expanded", String(b.dataset.comment === open?.comment.id));
  };

  const place = () => {
    if (!open) return;
    const { comment, box } = open;
    const page = host.page(comment.page);
    if (!page) return;
    const c = content.getBoundingClientRect();
    const p = page.getBoundingClientRect();
    const area: RasterRect = comment.area ?? { x: 0, y: 0, width: 0, height: 0 };
    const left = p.left - c.left + area.x * p.width;
    const right = left + area.width * p.width + GAP;
    const width = box.offsetWidth;
    const x = right + width <= content.clientWidth ? right : left - width - GAP;
    const y = p.top - c.top + area.y * p.height;
    box.style.left = `${Math.max(0, Math.min(x, content.clientWidth - width))}px`;
    box.style.top = `${Math.max(0, Math.min(y, content.clientHeight - box.offsetHeight))}px`;
  };

  const focusBack = (from: HTMLElement | null) => (from?.isConnected && !from.closest("[hidden]") ? from : scroller).focus({ preventScroll: true });

  /** `back`: the focus, if it is in the box, goes where it came from. */
  const close = (back: boolean) => {
    if (!open) return;
    const { box, from } = open;
    const inside = box.contains((box.getRootNode() as Document | ShadowRoot).activeElement);
    open = null;
    box.remove();
    mark();
    host.opened(null);
    if (back && inside) focusBack(from);
  };

  const show = (comment: DocumentComment | null, from?: HTMLElement) => {
    if (!comment) return close(true);
    const was = from ?? open?.from ?? ((root.getRootNode() as Document | ShadowRoot).activeElement as HTMLElement | null);
    close(false);
    const box = doc.createElement("div");
    box.className = "exav-viewer-comment-box";
    box.setAttribute("role", "dialog");
    box.tabIndex = -1;
    write(box, comment);
    content.append(box);
    open = { comment, box, from: was && was !== doc.body ? was : null };
    mark();
    place();
    box.focus({ preventScroll: true });
    host.opened(comment.id);
  };

  const toggle = (comment: DocumentComment, from: HTMLElement | undefined) => (open?.comment.id === comment.id ? close(true) : show(comment, from));

  const onKey = (e: KeyboardEvent) => {
    if (e.key !== "Escape" || !open) return;
    // The dialog around the viewer closes on Escape: this one only closes the box.
    e.preventDefault();
    e.stopPropagation();
    const { from } = open;
    close(false);
    focusBack(from);
  };

  /** A press anywhere but in the box or on its own control closes it. */
  const onPress = (e: PointerEvent) => {
    if (!open) return;
    const path = e.composedPath();
    if (path.includes(open.box) || path.some((el) => el instanceof HTMLElement && el.dataset.comment === open!.comment.id)) return;
    const { box, from } = open;
    const inside = box.contains((box.getRootNode() as Document | ShadowRoot).activeElement);
    close(false);
    if (!inside) return;
    // Once the press has given the focus to what it was on, if anything.
    doc.addEventListener(
      "pointerup",
      () => {
        const active = (root.getRootNode() as Document | ShadowRoot).activeElement;
        if (!active || active === doc.body || active === scroller) focusBack(from);
      },
      { once: true },
    );
  };

  /** A click on the text under a markup's comment: the smallest comment there. */
  const onClick = (e: MouseEvent) => {
    const target = e.target instanceof Element ? e.target : null;
    if (!revealed || e.defaultPrevented || !target || target.closest(".exav-viewer-pdf-link, .exav-viewer-pdf-comment, .exav-viewer-comment-box")) return;
    // The end of a drag that selected text is not a click on a comment.
    if (doc.getSelection()?.isCollapsed === false) return;
    const page = target.closest<HTMLElement>(".exav-viewer-pdf-page");
    if (!page) return;
    const r = page.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width;
    const y = (e.clientY - r.top) / r.height;
    const under = (loaded.get(Number(page.dataset.page) + 1) ?? []).filter((n) => n.area && x >= n.area.x && x <= n.area.x + n.area.width && y >= n.area.y && y <= n.area.y + n.area.height);
    const [first] = under.sort((a, b) => a.area!.width * a.area!.height - b.area!.width * b.area!.height);
    if (first) toggle(first, [...controls()].find((b) => b.dataset.comment === first.id));
  };

  const control = (comment: DocumentComment) => {
    const b = doc.createElement("button");
    b.type = "button";
    // A Word file draws nothing where a comment is, as a PDF does for its markups.
    b.className = `exav-viewer-pdf-comment${ICONS.has(comment.type) ? " exav-viewer-pdf-comment-icon" : comment.type === "Comment" ? " exav-viewer-pdf-comment-words" : ""}`;
    b.dataset.comment = comment.id;
    b.setAttribute("aria-haspopup", "dialog");
    b.setAttribute("aria-expanded", String(open?.comment.id === comment.id));
    b.setAttribute("aria-label", name(comment));
    const a = comment.area!;
    Object.assign(b.style, { left: `${a.x * 100}%`, top: `${a.y * 100}%`, width: `${a.width * 100}%`, height: `${a.height * 100}%` });
    b.addEventListener("click", () => toggle(comment, b));
    return b;
  };

  content.addEventListener("click", onClick);
  root.addEventListener("keydown", onKey);
  doc.addEventListener("pointerdown", onPress, true);

  return {
    addPage(page, box) {
      const layer = doc.createElement("div");
      layer.className = "exav-viewer-pdf-comments";
      box.append(layer);
      let live = true;
      let asked = false;
      const fill = () => {
        if (asked) return;
        asked = true;
        host.comments(page).then(
          (all) => {
            if (!live) return;
            const comments = host.max ? all.slice(0, host.max) : all;
            loaded.set(page, comments);
            for (const comment of comments) if (comment.area) layer.append(control(comment));
          },
          // Without its comments, the page is still shown.
          () => {},
        );
      };
      layers.set(layer, fill);
      if (revealed) fill();
      return () => {
        live = false;
        loaded.delete(page);
        layers.delete(layer);
        layer.remove();
      };
    },
    show: (comment) => show(comment),
    reveal(on) {
      if (!host.hidden || on === revealed) return;
      revealed = on;
      for (const [layer, fill] of layers) {
        layer.hidden = !on;
        if (on) fill();
      }
      if (!on) close(true);
    },
    place,
    localize(next, language) {
      t = next;
      locale = language;
      const byId = new Map([...loaded.values()].flat().map((n) => [n.id, n]));
      for (const b of controls()) {
        const n = byId.get(b.dataset.comment!);
        if (n) b.setAttribute("aria-label", name(n));
      }
      if (open) {
        // In place, and only for other words: the focus, a selection and where the box is scrolled to stay.
        const said = open.box.cloneNode(false) as HTMLElement;
        write(said, open.comment);
        if (!said.isEqualNode(open.box)) write(open.box, open.comment);
        place();
      }
    },
    destroy() {
      close(false);
      content.removeEventListener("click", onClick);
      root.removeEventListener("keydown", onKey);
      doc.removeEventListener("pointerdown", onPress, true);
    },
  };
}
