/**
 * The notes on the pages: a control over each note's place, and the small box
 * beside it with its author, date and text. Every string of the file is set as
 * text.
 */
import { builtinTranslate, type Translate } from "../core/messages.js";
import type { DocumentNote, NoteReply, RasterRect } from "../core/types.js";

/** The notes whose control takes the pointer: an icon of their own. The others lie over text, which stays selectable. */
const ICONS = new Set(["Text", "FileAttachment"]);
/** Between a note and its box, in px. */
const GAP = 8;

export interface NoteLayerHost {
  /** What holds the pages and scrolls with them: the box goes in it. */
  content: HTMLElement;
  root: HTMLElement;
  scroller: HTMLElement;
  page(page: number): HTMLElement | undefined;
  notes(page: number): Promise<DocumentNote[]>;
  /** The most controls of a page; 0, all of them. */
  max?: number;
  /** The box opened on a note, or closed. */
  opened(id: string | null): void;
}

export interface NoteLayer {
  /** The controls of a page near the view; returns what removes them. */
  addPage(page: number, box: HTMLElement): () => void;
  /** Opens the box of `note`, or closes it. */
  show(note: DocumentNote | null): void;
  /** After the pages changed size. */
  place(): void;
  localize(t: Translate, locale?: string): void;
  destroy(): void;
}

export function createNoteLayer(host: NoteLayerHost): NoteLayer {
  const { content, root, scroller } = host;
  const doc = root.ownerDocument;
  let t: Translate = builtinTranslate();
  let locale: string | undefined;
  /** The notes of the pages that have controls. */
  const loaded = new Map<number, DocumentNote[]>();
  let open: { note: DocumentNote; box: HTMLDivElement; from: HTMLElement | null } | null = null;

  const name = (n: DocumentNote) => (n.author ? t("note_by", { author: n.author }) : t("note"));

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

  const part = (className: string, n: NoteReply, file?: string) => {
    const el = element("div", className);
    const head = element("p", "exav-viewer-note-head");
    if (n.author) head.append(element("strong", "exav-viewer-note-author", n.author));
    const time = date(n.date);
    if (time) head.append(time);
    if (head.childNodes.length) el.append(head);
    if (n.text) el.append(element("p", "exav-viewer-note-text", n.text));
    if (file !== undefined) el.append(element("p", "exav-viewer-note-file", t("note_file", { name: file })));
    return el;
  };

  const write = (box: HTMLElement, note: DocumentNote) => {
    box.setAttribute("aria-label", name(note));
    box.replaceChildren(part("exav-viewer-note", note, note.file), ...note.replies.map((r) => part("exav-viewer-note exav-viewer-note-reply", r)));
  };

  const controls = () => content.querySelectorAll<HTMLButtonElement>(".exav-viewer-pdf-note");
  const mark = () => {
    for (const b of controls()) b.setAttribute("aria-expanded", String(b.dataset.note === open?.note.id));
  };

  const place = () => {
    if (!open) return;
    const { note, box } = open;
    const page = host.page(note.page);
    if (!page) return;
    const c = content.getBoundingClientRect();
    const p = page.getBoundingClientRect();
    const area: RasterRect = note.area ?? { x: 0, y: 0, width: 0, height: 0 };
    const left = p.left - c.left + area.x * p.width;
    const right = left + area.width * p.width + GAP;
    const width = box.offsetWidth;
    const x = right + width <= content.clientWidth ? right : left - width - GAP;
    const y = p.top - c.top + area.y * p.height;
    box.style.left = `${Math.max(0, Math.min(x, content.clientWidth - width))}px`;
    box.style.top = `${Math.max(0, Math.min(y, content.clientHeight - box.offsetHeight))}px`;
  };

  const focusBack = (from: HTMLElement | null) => (from?.isConnected ? from : scroller).focus({ preventScroll: true });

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

  const show = (note: DocumentNote | null, from?: HTMLElement) => {
    if (!note) return close(true);
    const was = from ?? open?.from ?? ((root.getRootNode() as Document | ShadowRoot).activeElement as HTMLElement | null);
    close(false);
    const box = doc.createElement("div");
    box.className = "exav-viewer-note-box";
    box.setAttribute("role", "dialog");
    box.tabIndex = -1;
    write(box, note);
    content.append(box);
    open = { note, box, from: was && was !== doc.body ? was : null };
    mark();
    place();
    box.focus({ preventScroll: true });
    host.opened(note.id);
  };

  const toggle = (note: DocumentNote, from: HTMLElement | undefined) => (open?.note.id === note.id ? close(true) : show(note, from));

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
    if (path.includes(open.box) || path.some((el) => el instanceof HTMLElement && el.dataset.note === open!.note.id)) return;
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

  /** A click on the text under a markup's note: the smallest note there. */
  const onClick = (e: MouseEvent) => {
    const target = e.target instanceof Element ? e.target : null;
    if (e.defaultPrevented || !target || target.closest(".exav-viewer-pdf-link, .exav-viewer-pdf-note, .exav-viewer-note-box")) return;
    // The end of a drag that selected text is not a click on a note.
    if (doc.getSelection()?.isCollapsed === false) return;
    const page = target.closest<HTMLElement>(".exav-viewer-pdf-page");
    if (!page) return;
    const r = page.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width;
    const y = (e.clientY - r.top) / r.height;
    const under = (loaded.get(Number(page.dataset.page) + 1) ?? []).filter((n) => n.area && x >= n.area.x && x <= n.area.x + n.area.width && y >= n.area.y && y <= n.area.y + n.area.height);
    const [first] = under.sort((a, b) => a.area!.width * a.area!.height - b.area!.width * b.area!.height);
    if (first) toggle(first, [...controls()].find((b) => b.dataset.note === first.id));
  };

  const control = (note: DocumentNote) => {
    const b = doc.createElement("button");
    b.type = "button";
    b.className = `exav-viewer-pdf-note${ICONS.has(note.type) ? " exav-viewer-pdf-note-icon" : ""}`;
    b.dataset.note = note.id;
    b.setAttribute("aria-haspopup", "dialog");
    b.setAttribute("aria-expanded", String(open?.note.id === note.id));
    b.setAttribute("aria-label", name(note));
    const a = note.area!;
    Object.assign(b.style, { left: `${a.x * 100}%`, top: `${a.y * 100}%`, width: `${a.width * 100}%`, height: `${a.height * 100}%` });
    b.addEventListener("click", () => toggle(note, b));
    return b;
  };

  content.addEventListener("click", onClick);
  root.addEventListener("keydown", onKey);
  doc.addEventListener("pointerdown", onPress, true);

  return {
    addPage(page, box) {
      const layer = doc.createElement("div");
      layer.className = "exav-viewer-pdf-notes";
      box.append(layer);
      let live = true;
      host.notes(page).then(
        (all) => {
          if (!live) return;
          const notes = host.max ? all.slice(0, host.max) : all;
          loaded.set(page, notes);
          for (const note of notes) if (note.area) layer.append(control(note));
        },
        // Without its notes, the page is still shown.
        () => {},
      );
      return () => {
        live = false;
        loaded.delete(page);
        layer.remove();
      };
    },
    show: (note) => show(note),
    place,
    localize(next, language) {
      t = next;
      locale = language;
      const byId = new Map([...loaded.values()].flat().map((n) => [n.id, n]));
      for (const b of controls()) {
        const n = byId.get(b.dataset.note!);
        if (n) b.setAttribute("aria-label", name(n));
      }
      if (open) {
        // In place, and only for other words: the focus, a selection and where the box is scrolled to stay.
        const said = open.box.cloneNode(false) as HTMLElement;
        write(said, open.note);
        if (!said.isEqualNode(open.box)) write(open.box, open.note);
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
