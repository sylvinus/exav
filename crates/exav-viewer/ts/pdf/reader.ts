/**
 * A PDF in one vertical scroll.
 *
 * Only what is near the viewport is drawn (a page is ~18 MB of bitmap; forty
 * of them do not fit in an iPad), every page box has its final size before
 * anything is drawn so the scrollbar never jumps, and pages scrolled far
 * past are released.
 *
 * Two fingers, Safari's trackpad gesture, or ctrl+wheel (how Chrome and
 * Firefox report a trackpad pinch) zoom. During the gesture the content is
 * only scaled with a CSS transform; on release it is laid out at the new
 * width in the same frame and the scroll set so the point under the fingers
 * stays there. Past `pageMaxPixels` a page's own bitmap stops growing, and
 * what is on screen is redrawn sharp on a canvas laid over it.
 *
 * Over each page near the viewport lie its text, transparent, to select and
 * copy (the engine's text layer), its links and, where the engine reports them,
 * its comments. A link to another place in the document scrolls there; one to an
 * address calls `window.open`, which the sandboxed frame turns into the host's
 * question.
 */
import { builtinTranslate, type Translate } from "../core/messages.js";
import { onDemand, writable } from "../core/store.js";
import { createCommentLayer } from "../comments/comment-box.js";
import type { DocumentComment, DragController,OutlineEntry, PagesController, PlacedHighlight, RasterRect, Viewport, ViewportController, ZoomController, OutlineController } from "../core/types.js";
import type { FindMark, FindMatches } from "./find.js";
import { createTextEnds } from "./text-end.js";
import { renderDpr, type LoadedPdf, type PageRegion, type PdfLink, type PdfPriority } from "./engine.js";

export interface ReaderOptions {
  minZoom: number;
  maxZoom: number;
  /** What a mouse drag does on a page larger than the viewer (see `DragController`). */
  drag: "pan" | "select";
  prerenderMargin: string;
  pageMaxPixels: number;
  detailMaxPixels: number;
  detailMargin: number;
  detailDelayMs: number;
  /** Comments are shown, where the engine reports them; told what the box is open on. `hidden`: once revealed. */
  comments?: { opened(id: string | null): void; max: number; hidden?: boolean };
  /** The file's name, which names the scrolled area for a screen reader. */
  name?: string;
}

export const READER_DEFAULTS: ReaderOptions = {
  // Zoom is a multiple of the page fitted to the width: a quarter shows a whole page, and more, on any screen.
  minZoom: 0.25,
  maxZoom: 6,
  drag: "pan",
  prerenderMargin: "100%",
  // Half of iOS Safari's per-canvas ceiling: a few pages are alive at once.
  pageMaxPixels: 8_388_608,
  // Under iOS Safari's ceiling of 16,777,216.
  detailMaxPixels: 16_000_000,
  detailMargin: 64,
  detailDelayMs: 150,
};

/** Air left above a heading jumped to. */
const JUMP_MARGIN = 12;
const PADDING = 12;
/** How long a ctrl+wheel pinch waits for its next event before it ends. */
const WHEEL_PINCH_IDLE_MS = 160;

interface Point {
  x: number;
  y: number;
}

interface Pinch {
  content: Point;
  scroll: Point;
  origin: Point;
  anchor: { page: number; fx: number; fy: number };
  scale: number;
  mid: Point;
}

interface GestureEventLike extends UIEvent {
  scale: number;
  clientX: number;
  clientY: number;
}

export interface Reader {
  pages: PagesController;
  zoom: ZoomController;
  drag: DragController;
  outline: OutlineController;
  /** The part of the page in view. */
  viewport: ViewportController;
  /**
   * Shows another document in place of this one, at the same zoom and scroll
   * position. The old `doc` is the caller's to destroy afterwards.
   */
  replace(doc: LoadedPdf, sizes: { width: number; height: number }[], name?: string): void;
  /**
   * Shows `doc`, which has the pages shown and more after them. Pages of
   * unchanged size keep their place and picture until drawn again, and the one
   * holding a selection keeps its text. The old `doc` is the caller's to destroy.
   */
  grow(doc: LoadedPdf, sizes: { width: number; height: number }[]): void;
  /** Draws the pages again, with their text and links: the document shows something else (its layers). */
  redraw(): void;
  /** Draws `items` over their pages in place of those drawn; `current` is outlined. */
  highlight(items: readonly PlacedHighlight[], current: string | null): void;
  /** Brings `area` of `page` (fractions of it) to the middle of the view, or the page's top without one. */
  reveal(page: number, area: RasterRect | null, smooth: boolean): void;
  /** The find's matches, marked on the pages near the view; `current` is outlined. */
  mark(matches: FindMatches, current: FindMark | null): void;
  /** Goes to `comment` and opens its box; null closes the box. */
  showComment(comment: DocumentComment | null): void;
  /** Of `hidden` comments: whether the pages show where they are. */
  revealComments(on: boolean): void;
  /** The language of the links' and comments' labels, and of the comments' box. */
  localize(t: Translate, locale?: string): void;
  resize(): void;
  destroy(): void;
}

/** A page counts as larger than the viewer, and a drag as a pan, from this zoom above the minimum. */
const ZOOMED = 1.001;
/** A drag that moved less is a click. */
const DRAG_SLOP = 4;
/** A font that comes sooner than this brings its text with no sign of the wait. */
const FONT_SIGN_AFTER_MS = 500;

/** `sizes`: each page's, in PDF points (`LoadedPdf.pageSize`). */
export function createReader(
  host: HTMLElement,
  initial: LoadedPdf,
  initialSizes: { width: number; height: number }[],
  options: ReaderOptions,
  onError: (error: unknown) => void,
): Reader {
  let doc = initial;
  let sizes = initialSizes;
  let aspects = sizes.map((s) => s.width / s.height);
  const root = document.createElement("div");
  root.className = "exav-viewer-pdf";
  // Scrolling stays the browser's, zooming never is: its zoom takes the page.
  root.style.touchAction = "pan-x pan-y";
  const scroller = document.createElement("div");
  scroller.className = "exav-viewer-pdf-scroller";
  // A press on the pages gives the viewer the keyboard (Ctrl+F is the viewer's only then).
  scroller.tabIndex = 0;
  // Without a role, a screen reader ignores the label of a div.
  const nameArea = (name: string | undefined) => {
    if (!name) return;
    scroller.setAttribute("role", "region");
    scroller.setAttribute("aria-label", name);
  };
  nameArea(options.name);
  const content = document.createElement("div");
  content.className = "exav-viewer-pdf-content";
  scroller.append(content);
  root.append(scroller);
  host.append(root);

  const boxes: HTMLDivElement[] = [];
  const canvases: HTMLCanvasElement[] = [];
  const details: HTMLCanvasElement[] = [];
  /** One box per page of the current document, empty until drawn. */
  const build = () => {
    aspects.forEach((_, page) => {
      if (boxes[page]) return;
      const box = document.createElement("div");
      box.className = "exav-viewer-pdf-page";
      box.dataset.page = String(page);
      const canvas = document.createElement("canvas");
      canvas.className = "exav-viewer-pdf-bitmap";
      const detail = document.createElement("canvas");
      detail.className = "exav-viewer-pdf-detail";
      detail.setAttribute("aria-hidden", "true");
      box.append(canvas, detail);
      content.append(box);
      boxes.push(box);
      canvases.push(canvas);
      details.push(detail);
    });
  };
  build();

  let fitWidth = 0;
  let zoom = 1;
  let pinch: Pinch | null = null;
  let detailTimer: ReturnType<typeof setTimeout> | undefined;
  let destroyed = false;
  /**
   * The last highlight revealed, revealed again when the pages are laid out
   * at another width (the viewer's box took its size after the file opened),
   * until the user moves the view.
   */
  let held: { page: number; area: RasterRect | null } | null = null;
  const near = new Set<number>([0]);
  const drawnAt = new Map<number, number>();

  const pages = writable<{ unit: "page" | "slide"; current: number; total: number; label?: string; more?: true } | null>({
    unit: "page",
    current: 1,
    total: aspects.length,
    ...(initial.more && { more: true as const }),
  });
  /** The file's own page numbers, where they differ from the places. */
  let labels: string[] | null = null;
  const sayPage = () => {
    const current = currentPage();
    const label = labels?.[current - 1];
    pages.set({ unit: "page", current, total: aspects.length, ...(label !== undefined && { label }), ...(doc.more && { more: true as const }) });
  };
  const zoomState = writable({ scale: 1, min: options.minZoom, max: options.maxZoom });
  const outline = writable<readonly OutlineEntry[]>([]);
  const viewport = writable<Viewport | null>(null);

  // A drag pans where a page is larger than the viewer, if the user did not
  // choose to select; below that it selects, as there is nothing to pan.
  let choice = options.drag;
  const dragState = writable<{ mode: "pan" | "select"; available: boolean }>({ mode: "select", available: false });
  const updateDrag = () => {
    const available = zoom > ZOOMED;
    const mode = available ? choice : "select";
    root.dataset.drag = mode;
    const now = dragState.get();
    if (now.mode !== mode || now.available !== available) dragState.set({ mode, available });
  };

  const pageWidth = () => Math.round(fitWidth * zoom);
  const bitmapWidth = (page: number) => {
    const aspect = aspects[page] ?? 1;
    return Math.min(pageWidth(), Math.floor(Math.sqrt(options.pageMaxPixels * aspect) / renderDpr()));
  };

  const layout = () => {
    const w = pageWidth();
    boxes.forEach((box, i) => {
      box.style.width = `${w}px`;
      box.style.height = `${w / (aspects[i] ?? 1)}px`;
      // What the text layer is sized by.
      box.style.setProperty("--scale-factor", String(w / (sizes[i]?.width || 1)));
    });
    commentLayer?.place();
    updateViewport();
  };

  const commentLayer = options.comments
    ? createCommentLayer({
        content,
        root,
        scroller,
        page: (page) => boxes[page - 1],
        comments: (page) => doc.comments?.(page) ?? Promise.resolve([]),
        opened: options.comments.opened,
        max: options.comments.max,
        hidden: options.comments.hidden,
      })
    : null;

  // ── text, links and comments ──
  const overlays = new Map<number, () => void>();
  /** Reads the links of a page with overlays again. */
  const linkReaders = new Map<number, () => void>();

  /** The page a named action leads to from page `at`. */
  const actionPage = (action: Extract<PdfLink, { action: unknown }>["action"], at: number) =>
    Math.min(aspects.length, Math.max(1, { next: at + 1, prev: at - 1, first: 1, last: aspects.length }[action]));

  const follow = (link: PdfLink) => {
    if ("url" in link) {
      window.open(link.url, "_blank", "noopener,noreferrer");
      return;
    }
    if ("action" in link) {
      goTo(actionPage(link.action, currentPage()), null, true);
      return;
    }
    void doc.destination(link.dest).then((d) => {
      if (d && !destroyed) goTo(d.pageNumber, d.offset, true);
    });
  };

  let words: Translate = builtinTranslate();

  // ── pages whose text is waiting for a font ──
  const fontSigns = new Map<number, { sign: HTMLDivElement; timer: ReturnType<typeof setTimeout> }>();
  const showFontWaits = (waiting: ReadonlySet<number>) => {
    for (const [page, { sign, timer }] of fontSigns) {
      if (waiting.has(page + 1)) continue;
      clearTimeout(timer);
      sign.remove();
      fontSigns.delete(page);
    }
    for (const number of waiting) {
      const page = number - 1;
      const box = boxes[page];
      if (!box || fontSigns.has(page)) continue;
      // There, empty, before it says anything: a screen reader reads what
      // changes in a status, not one that comes with its words.
      const sign = document.createElement("div");
      sign.className = "exav-viewer-pdf-font-wait";
      sign.setAttribute("role", "status");
      box.append(sign);
      fontSigns.set(page, { sign, timer: setTimeout(() => (sign.textContent = words("pdf_font_loading")), FONT_SIGN_AFTER_MS) });
    }
  };
  let unfollowFonts = () => {};
  const followFonts = () => {
    unfollowFonts();
    showFontWaits(new Set());
    const waits = doc.fontWaits;
    unfollowFonts = waits?.subscribe(() => showFontWaits(waits.get())) ?? (() => {});
    if (waits) showFontWaits(waits.get());
  };
  /** A link to a page is named by it, once known. */
  const nameLink = (a: HTMLElement) => a.setAttribute("aria-label", words("link_page", { page: Number(a.dataset.page) }));

  /** `from`: the number of the page the link is on. */
  const linkElement = (link: PdfLink, area: PageRegion, from: number) => {
    const a = document.createElement("a");
    a.className = "exav-viewer-pdf-link";
    a.style.left = `${area.x * 100}%`;
    a.style.top = `${area.y * 100}%`;
    a.style.width = `${area.width * 100}%`;
    a.style.height = `${area.height * 100}%`;
    // An address shows where it goes; a destination has none to show.
    a.href = "url" in link ? link.url : "#";
    if ("url" in link) {
      a.rel = "noopener noreferrer";
      // The box is empty: its text is the page's, under it.
      a.setAttribute("aria-label", link.url);
    } else {
      const to =
        "action" in link
          ? Promise.resolve(actionPage(link.action, from))
          : doc.destination(link.dest).then((d) => d?.pageNumber);
      void to.then(
        (page) => {
          if (!page) return;
          a.dataset.page = String(page);
          nameLink(a);
        },
        // A destination that cannot be read leaves the link unnamed.
        () => {},
      );
    }
    a.addEventListener("click", (e) => {
      e.preventDefault();
      follow(link);
    });
    return a;
  };

  const addOverlay = (page: number) => {
    const box = boxes[page];
    if (!box) return;
    const text = document.createElement("div");
    text.className = "exav-viewer-pdf-text";
    const links = document.createElement("div");
    links.className = "exav-viewer-pdf-links";
    box.append(text, links);
    let live = true;
    const task = doc.textLayer(page + 1, text);
    task.done.then(
      () => {
        if (live) textEnds.add(text);
      },
      // Without its text, the page is still shown.
      () => {},
    );
    const readLinks = () => {
      const from = doc;
      void from.links(page + 1).then((list) => {
        if (!live || from !== doc) return;
        links.replaceChildren(...list.flatMap((link) => link.areas.map((area) => linkElement(link, area, page + 1))));
      });
    };
    readLinks();
    const removeComments = commentLayer?.addPage(page + 1, box);
    linkReaders.set(page, readLinks);
    overlays.set(page, () => {
      live = false;
      task.cancel();
      text.remove();
      links.remove();
      removeComments?.();
      linkReaders.delete(page);
    });
  };

  const refreshOverlays = () => {
    for (const page of near) if (!overlays.has(page)) addOverlay(page);
    for (const [page, remove] of overlays) {
      if (near.has(page)) continue;
      remove();
      overlays.delete(page);
    }
  };

  const textEnds = createTextEnds(content);

  /** Whether any of the page is in the view, and not only close to it. */
  const inView = (page: number) => {
    const view = scroller.getBoundingClientRect();
    const box = boxes[page]?.getBoundingClientRect();
    return !!box && box.bottom > view.top && box.top < view.bottom;
  };

  const draw = (page: number, priority: PdfPriority) => {
    const canvas = canvases[page];
    if (!canvas || pageWidth() === 0) return;
    const width = bitmapWidth(page);
    if (drawnAt.get(page) === width) return;
    drawnAt.set(page, width);
    doc.renderPageTo(canvas, page + 1, width, undefined, priority).catch((error) => {
      drawnAt.delete(page);
      if (!destroyed) onError(error);
    });
  };

  /** A page asked for near the view may be in it by now, and the reverse. */
  const prioritise = (shown = new Set([...near].filter(inView))) => {
    for (const page of near) {
      const canvas = canvases[page];
      if (canvas) doc.setPriority(canvas, shown.has(page) ? "screen" : "near");
    }
  };

  const release = (canvas: HTMLCanvasElement) => {
    doc.cancelRender(canvas);
    canvas.width = 0;
    canvas.height = 0;
  };

  /** The details asked for and not given back, drawn or not yet. */
  const wanted = new WeakSet<HTMLCanvasElement>();
  const releaseDetail = (detail: HTMLCanvasElement) => {
    if (!wanted.delete(detail)) return;
    release(detail);
    detail.style.display = "";
  };

  /** A box laid over a page, in fractions of it. */
  const area = (className: string, r: RasterRect) => {
    const box = document.createElement("div");
    box.className = className;
    box.style.left = `${r.x * 100}%`;
    box.style.top = `${r.y * 100}%`;
    box.style.width = `${r.width * 100}%`;
    box.style.height = `${r.height * 100}%`;
    return box;
  };

  // ── the find's matches: only on the pages near the view, of which there may be thousands ──
  let marks: { matches: FindMatches; current: FindMark | null } | null = null;
  const markLayers: HTMLDivElement[] = [];
  const drawMarks = () => {
    for (const layer of markLayers.splice(0)) layer.remove();
    if (!marks) return;
    for (const page of near) {
      const found = marks.matches.get(page + 1);
      const box = boxes[page];
      if (!found || !box) continue;
      const layer = document.createElement("div");
      layer.className = "exav-viewer-highlights exav-viewer-find-layer";
      layer.setAttribute("aria-hidden", "true");
      found.forEach((rects, index) => {
        const group = document.createElement("div");
        const current = marks!.current?.page === page + 1 && marks!.current.index === index;
        group.className = `exav-viewer-find-match${current ? " exav-viewer-find-current" : ""}`;
        for (const r of rects) group.append(area("exav-viewer-find-box", r));
        layer.append(group);
      });
      box.querySelector(".exav-viewer-pdf-detail")!.after(layer);
      markLayers.push(layer);
    }
  };

  const refresh = () => {
    // What is in view is asked for first.
    const shown = new Set([...near].filter(inView));
    for (const page of shown) draw(page, "screen");
    for (const page of near) if (!shown.has(page)) draw(page, "near");
    prioritise(shown);
    canvases.forEach((canvas, page) => {
      if (near.has(page) || !drawnAt.has(page)) return;
      release(canvas);
      drawnAt.delete(page);
    });
    refreshOverlays();
    drawMarks();
  };

  const drawDetail = () => {
    if (destroyed || pageWidth() === 0) return;
    const view = scroller.getBoundingClientRect();
    const dpr = renderDpr();
    details.forEach((detail, page) => {
      const box = boxes[page]!;
      if (!near.has(page) || bitmapWidth(page) >= pageWidth()) return releaseDetail(detail);
      const rect = box.getBoundingClientRect();
      const visible = (margin: number): PageRegion => {
        const x = Math.max(0, view.left - rect.left - margin);
        const y = Math.max(0, view.top - rect.top - margin);
        return {
          x,
          y,
          width: Math.min(rect.width, view.right - rect.left + margin) - x,
          height: Math.min(rect.height, view.bottom - rect.top + margin) - y,
        };
      };
      const fits = (r: PageRegion) => r.width * r.height * dpr * dpr <= options.detailMaxPixels;
      let region = visible(options.detailMargin);
      if (!fits(region)) region = visible(0);
      if (region.width <= 0 || region.height <= 0 || !fits(region)) return releaseDetail(detail);
      wanted.add(detail);
      doc
        .renderPageTo(detail, page + 1, pageWidth(), region, "screen")
        .then((drew) => {
          if (!drew) return;
          // In fractions of the page, so it stays in place after the next zoom
          // resizes the page and before it is redrawn.
          detail.style.left = `${(region.x / rect.width) * 100}%`;
          detail.style.top = `${(region.y / rect.height) * 100}%`;
          detail.style.width = `${(region.width / rect.width) * 100}%`;
          detail.style.height = `${(region.height / rect.height) * 100}%`;
          detail.style.display = "block";
        })
        .catch(() => releaseDetail(detail));
    });
  };

  const scheduleDetail = () => {
    clearTimeout(detailTimer);
    detailTimer = setTimeout(() => {
      if (!pinch) drawDetail();
    }, options.detailDelayMs);
  };

  const measure = () => {
    const w = Math.max(320, scroller.clientWidth - 2 * PADDING);
    if (w === fitWidth) return;
    fitWidth = w;
    layout();
    if (held) reveal(held.page, held.area, false);
    refresh();
    scheduleDetail();
  };

  const currentPage = () => {
    const top = scroller.getBoundingClientRect().top;
    const middle = scroller.clientHeight / 2;
    let page = 1;
    boxes.forEach((box, i) => {
      if (box.getBoundingClientRect().top - top <= middle) page = i + 1;
    });
    return page;
  };

  /** Whether the viewport store has a listener: only then is it kept up to date. */
  let following = false;
  const updateViewport = () => following && measureViewport();
  /** The part of the page in the middle of the viewer that is in view, in fractions of the page. */
  const measureViewport = () => {
    const page = currentPage();
    const box = boxes[page - 1];
    if (!box) return viewport.set(null);
    const view = scroller.getBoundingClientRect();
    const b = box.getBoundingClientRect();
    const left = Math.max(b.left, view.left);
    const top = Math.max(b.top, view.top);
    const right = Math.min(b.right, view.left + scroller.clientWidth);
    const bottom = Math.min(b.bottom, view.top + scroller.clientHeight);
    if (!(b.width > 0 && b.height > 0 && right > left && bottom > top)) return viewport.set(null);
    const next = { x: (left - b.left) / b.width, y: (top - b.top) / b.height, width: (right - left) / b.width, height: (bottom - top) / b.height };
    const now = viewport.get();
    const same = now && now.page === page && (["x", "y", "width", "height"] as const).every((k) => Math.abs((now.region as RasterRect)[k] - next[k]) < 1e-4);
    if (!same) viewport.set({ space: "page", page, region: next });
  };

  const onScroll = () => {
    sayPage();
    updateViewport();
    prioritise();
    scheduleDetail();
  };

  // ── zoom ──
  const begin = (mid: Point) => {
    if (pinch) return;
    clearTimeout(detailTimer);
    let anchor = { page: 0, fx: 0, fy: 0 };
    let nearest = Infinity;
    boxes.forEach((box, page) => {
      const r = box.getBoundingClientRect();
      const distance = Math.max(r.top - mid.y, 0, mid.y - r.bottom);
      if (distance < nearest) {
        nearest = distance;
        anchor = { page, fx: (mid.x - r.left) / (r.width || 1), fy: (mid.y - r.top) / (r.height || 1) };
      }
    });
    const c = content.getBoundingClientRect();
    pinch = {
      content: { x: c.left, y: c.top },
      scroll: { x: scroller.scrollLeft, y: scroller.scrollTop },
      origin: { x: mid.x - c.left, y: mid.y - c.top },
      anchor,
      scale: 1,
      mid,
    };
    content.style.transformOrigin = "0 0";
    content.style.willChange = "transform";
  };

  const update = (mid: Point, factor: number) => {
    if (!pinch) return;
    const scale = Math.min(options.maxZoom / zoom, Math.max(options.minZoom / zoom, factor));
    pinch.scale = scale;
    pinch.mid = mid;
    // Where the content sits now without the transform: a scroll may still run.
    const left = pinch.content.x - (scroller.scrollLeft - pinch.scroll.x);
    const top = pinch.content.y - (scroller.scrollTop - pinch.scroll.y);
    const tx = mid.x - left - scale * pinch.origin.x;
    const ty = mid.y - top - scale * pinch.origin.y;
    content.style.transform = `translate(${tx}px, ${ty}px) scale(${scale})`;
  };

  const end = () => {
    const p = pinch;
    pinch = null;
    if (!p) return;
    held = null;
    zoom = Math.min(options.maxZoom, Math.max(options.minZoom, zoom * p.scale));
    // Laid out now, so the transform goes and the scroll is set before paint.
    layout();
    content.style.transform = "";
    content.style.willChange = "";
    const box = boxes[p.anchor.page];
    if (box) {
      const r = box.getBoundingClientRect();
      scroller.scrollLeft += r.left + p.anchor.fx * r.width - p.mid.x;
      scroller.scrollTop += r.top + p.anchor.fy * r.height - p.mid.y;
    }
    zoomState.set({ scale: zoom, min: options.minZoom, max: options.maxZoom });
    updateDrag();
    refresh();
    scheduleDetail();
  };

  const pair = (e: TouchEvent) => {
    const a = e.touches[0];
    const b = e.touches[1];
    if (!a || !b) return null;
    return {
      mid: { x: (a.clientX + b.clientX) / 2, y: (a.clientY + b.clientY) / 2 },
      distance: Math.max(1, Math.hypot(b.clientX - a.clientX, b.clientY - a.clientY)),
    };
  };
  let touching = false;
  let startDistance = 1;
  const onTouchStart = (e: TouchEvent) => {
    const two = pair(e);
    if (!two || touching) return;
    touching = true;
    startDistance = two.distance;
    begin(two.mid);
  };
  const onTouchMove = (e: TouchEvent) => {
    if (!touching) return;
    const two = pair(e);
    if (!two) return;
    if (e.cancelable) e.preventDefault();
    update(two.mid, two.distance / startDistance);
  };
  const onTouchEnd = (e: TouchEvent) => {
    if (!touching || e.touches.length >= 2) return;
    touching = false;
    end();
  };
  // Safari's trackpad pinch. Cancelled in every case: unhandled, it zooms the page.
  const onGestureStart = (e: Event) => {
    e.preventDefault();
    if (touching) return;
    const g = e as GestureEventLike;
    begin({ x: g.clientX, y: g.clientY });
  };
  const onGestureChange = (e: Event) => {
    e.preventDefault();
    if (touching) return;
    const g = e as GestureEventLike;
    update({ x: g.clientX, y: g.clientY }, g.scale);
  };
  const onGestureEnd = (e: Event) => {
    e.preventDefault();
    if (!touching) end();
  };
  // Chrome and Firefox report a trackpad pinch as a wheel with ctrlKey.
  let wheelFactor = 1;
  let wheelTimer: ReturnType<typeof setTimeout> | undefined;
  const onWheel = (e: WheelEvent) => {
    if (!e.ctrlKey) return;
    e.preventDefault();
    if (!pinch) {
      wheelFactor = 1;
      begin({ x: e.clientX, y: e.clientY });
    }
    wheelFactor *= Math.exp(-e.deltaY / 100);
    update({ x: e.clientX, y: e.clientY }, wheelFactor);
    clearTimeout(wheelTimer);
    wheelTimer = setTimeout(end, WHEEL_PINCH_IDLE_MS);
  };

  // ── a mouse drag pans, when it is chosen and the page is larger than the viewer ──
  let panning: { x: number; y: number; left: number; top: number; moved: boolean } | null = null;
  const swallowClick = (e: MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
  };
  const onPanMove = (e: MouseEvent) => {
    if (!panning) return;
    const dx = e.clientX - panning.x;
    const dy = e.clientY - panning.y;
    if (!panning.moved && Math.hypot(dx, dy) < DRAG_SLOP) return;
    panning.moved = true;
    scroller.scrollLeft = panning.left - dx;
    scroller.scrollTop = panning.top - dy;
  };
  const onPanEnd = () => {
    const was = panning;
    panning = null;
    root.classList.remove("exav-viewer-pdf-panning");
    document.removeEventListener("mousemove", onPanMove);
    document.removeEventListener("mouseup", onPanEnd);
    if (!was?.moved) return;
    // The click that ends a drag follows no link under the pointer. It comes
    // right after the release, or not at all (released elsewhere).
    scroller.addEventListener("click", swallowClick, { capture: true, once: true });
    setTimeout(() => scroller.removeEventListener("click", swallowClick, { capture: true }), 0);
  };
  const onPanStart = (e: MouseEvent) => {
    if (e.button !== 0 || dragState.get().mode !== "pan") return;
    // The scrollbars are the scroller's own and take the press themselves.
    const r = scroller.getBoundingClientRect();
    if (e.clientX >= r.left + scroller.clientWidth || e.clientY >= r.top + scroller.clientHeight) return;
    // Before the text layer's own handler, and no selection starts.
    e.preventDefault();
    e.stopPropagation();
    // Which the press would have given, had it not been cancelled.
    scroller.focus({ preventScroll: true });
    panning = { x: e.clientX, y: e.clientY, left: scroller.scrollLeft, top: scroller.scrollTop, moved: false };
    root.classList.add("exav-viewer-pdf-panning");
    document.addEventListener("mousemove", onPanMove);
    document.addEventListener("mouseup", onPanEnd);
  };
  scroller.addEventListener("mousedown", onPanStart, { capture: true });

  scroller.addEventListener("scroll", onScroll, { passive: true });
  scroller.addEventListener("touchstart", onTouchStart, { passive: true });
  scroller.addEventListener("touchmove", onTouchMove, { passive: false });
  scroller.addEventListener("touchend", onTouchEnd);
  scroller.addEventListener("touchcancel", onTouchEnd);
  scroller.addEventListener("gesturestart", onGestureStart);
  scroller.addEventListener("gesturechange", onGestureChange);
  scroller.addEventListener("gestureend", onGestureEnd);
  scroller.addEventListener("wheel", onWheel, { passive: false });

  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        const page = Number((entry.target as HTMLElement).dataset.page);
        if (entry.isIntersecting) near.add(page);
        else near.delete(page);
      }
      refresh();
      scheduleDetail();
    },
    { root: scroller, rootMargin: `${options.prerenderMargin} 0px` },
  );
  for (const box of boxes) io.observe(box);
  const ro = new ResizeObserver(measure);
  ro.observe(scroller);
  measure();
  followFonts();

  // The outline after the pages, never in their way. The old one stays until the new one is read.
  const loadOutline = () => {
    const of = doc;
    void of
      .outline()
      .then((entries) => {
        if (!destroyed && of === doc) outline.set(entries.map((e) => ({ title: e.title, page: e.pageNumber, depth: e.depth, offset: e.offset })));
      })
      .catch(() => {});
  };
  loadOutline();
  const loadLabels = () => {
    const of = doc;
    void of.labels().then((list) => {
      if (destroyed || of !== doc || !list?.some((label, i) => label !== String(i + 1))) return;
      labels = list;
      sayPage();
    });
  };
  loadLabels();
  updateDrag();

  /** The place labelled `text`, else the one numbered it. */
  const placeOf = (text: string): number | null => {
    const wanted = text.trim();
    if (!wanted) return null;
    let at = labels?.indexOf(wanted) ?? -1;
    if (at < 0) at = labels?.findIndex((label) => label.toLowerCase() === wanted.toLowerCase()) ?? -1;
    if (at >= 0 && at < aspects.length) return at + 1;
    const n = /^\d+$/.test(wanted) ? Number(wanted) : 0;
    return n >= 1 && n <= aspects.length ? n : null;
  };

  /** A page, a link's or a heading's place: the view no longer holds a highlight. */
  const goTo = (page: number, offset: number | null, smooth: boolean) => {
    held = null;
    scrollToPage(page, offset, smooth);
  };
  const scrollToPage = (page: number, offset: number | null, smooth: boolean) => {
    const box = boxes[page - 1];
    if (!box) return;
    const pageTop = scroller.scrollTop + box.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
    const into = offset === null ? 0 : offset * box.getBoundingClientRect().height;
    scroller.scrollTo({
      top: Math.max(0, pageTop + into - (offset === null ? 0 : JUMP_MARGIN)),
      behavior: smooth ? "smooth" : "auto",
    });
  };

  const setScale = (scale: number, anchor?: Point) => {
    const r = scroller.getBoundingClientRect();
    const mid = anchor ? { x: r.left + anchor.x, y: r.top + anchor.y } : { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    begin(mid);
    update(mid, scale / zoom);
    end();
  };

  // ── highlights: boxes in fractions of their page, so a zoom moves them with it ──
  let highlights: { items: readonly PlacedHighlight[]; current: string | null } = { items: [], current: null };
  const highlightLayers: HTMLDivElement[] = [];
  const drawHighlights = () => {
    for (const layer of highlightLayers.splice(0)) layer.remove();
    const byPage = new Map<number, PlacedHighlight[]>();
    for (const item of highlights.items) {
      if (item.state !== "shown" || item.page === null || !boxes[item.page - 1]) continue;
      byPage.set(item.page, [...(byPage.get(item.page) ?? []), item]);
    }
    for (const [page, items] of byPage) {
      const box = boxes[page - 1]!;
      const layer = document.createElement("div");
      layer.className = "exav-viewer-highlights";
      for (const item of items) {
        const group = document.createElement("div");
        group.className = `exav-viewer-highlight${item.id === highlights.current ? " exav-viewer-highlight-current" : ""}`;
        group.dataset.highlight = item.id;
        const name = item.label ?? item.text;
        if (name) {
          group.setAttribute("role", "img");
          group.setAttribute("aria-label", name);
          group.title = item.label ?? "";
        } else group.setAttribute("aria-hidden", "true");
        // A custom property takes any value; the box's background takes only a colour from it.
        if (item.color) group.style.setProperty("--exav-viewer-highlight", item.color);
        for (const r of item.rects) group.append(area("exav-viewer-highlight-box", r));
        layer.append(group);
      }
      // Above the drawing, below the text layer and the links, which are added after.
      box.querySelector(".exav-viewer-pdf-detail")!.after(layer);
      highlightLayers.push(layer);
    }
  };

  const letGo = () => void (held = null);
  for (const type of ["wheel", "touchstart", "mousedown", "keydown"]) scroller.addEventListener(type, letGo, { passive: true, capture: true });

  const reveal = (page: number, area: RasterRect | null, smooth: boolean) => {
    const box = boxes[page - 1];
    if (!box || destroyed) return;
    held = { page, area };
    if (!area) return scrollToPage(page, null, smooth);
    const view = scroller.getBoundingClientRect();
    const b = box.getBoundingClientRect();
    const middle = (from: number, size: number, start: number, length: number, room: number) =>
      // In the middle, or its start at the top when it is taller than the view.
      size * length > room - 2 * JUMP_MARGIN ? from + start * size - JUMP_MARGIN : from + (start + length / 2) * size - room / 2;
    const top = scroller.scrollTop + b.top - view.top;
    const left = scroller.scrollLeft + b.left - view.left;
    scroller.scrollTo({
      top: Math.max(0, middle(top, b.height, area.y, area.height, scroller.clientHeight)),
      left: Math.max(0, middle(left, b.width, area.x, area.width, scroller.clientWidth)),
      behavior: smooth ? "smooth" : "auto",
    });
  };

  const replace = (next: LoadedPdf, nextSizes: { width: number; height: number }[], name?: string) => {
    if (destroyed) return;
    nameArea(name);
    // A pinch in flight ends where it is: its transform is on the old pages.
    if (pinch) end();
    commentLayer?.show(null);
    const left = scroller.scrollLeft;
    const top = scroller.scrollTop;
    io.disconnect();
    for (const remove of overlays.values()) remove();
    overlays.clear();
    // Released through the old document, which still knows these renders.
    for (const c of [...canvases, ...details]) release(c);
    for (const box of boxes) box.remove();
    boxes.length = canvases.length = details.length = 0;
    near.clear();
    near.add(0);
    drawnAt.clear();
    doc = next;
    sizes = nextSizes;
    aspects = sizes.map((s) => s.width / s.height);
    build();
    followFonts();
    layout();
    drawHighlights();
    // Gone with the boxes: the find marks its matches in the new document.
    markLayers.length = 0;
    marks = null;
    labels = null;
    for (const box of boxes) io.observe(box);
    // The same zoom, at the same place: what the reader was checking stays under the eye.
    scroller.scrollLeft = left;
    scroller.scrollTop = top;
    sayPage();
    updateViewport();
    refresh();
    scheduleDetail();
    loadOutline();
    loadLabels();
  };

  const grow = (next: LoadedPdf, nextSizes: { width: number; height: number }[]) => {
    if (destroyed) return;
    // The page at the top of the view and how far down it, for sizes that change.
    const top = scroller.getBoundingClientRect().top;
    const at = boxes.findIndex((box) => box.getBoundingClientRect().bottom > top);
    const before = at < 0 ? null : boxes[at]!.getBoundingClientRect();
    const into = before && before.height ? (top - before.top) / before.height : 0;
    const moved = at >= 0 && sizes.slice(0, at + 1).some((s, i) => s.width !== nextSizes[i]?.width || s.height !== nextSizes[i]?.height);
    for (const c of [...canvases, ...details]) doc.cancelRender(c);
    doc = next;
    sizes = nextSizes;
    aspects = sizes.map((s) => s.width / s.height);
    // Fewer pages only when the first ones were not final.
    for (const box of boxes.splice(aspects.length)) {
      io.unobserve(box);
      box.remove();
    }
    canvases.length = details.length = boxes.length;
    const shown = boxes.length;
    const selected = window.getSelection();
    for (const [page, remove] of overlays) {
      const box = boxes[page];
      if (box && selected && !selected.isCollapsed && selected.containsNode(box, true)) {
        // The text selected stays; a destination is the new document's to know.
        linkReaders.get(page)?.();
        continue;
      }
      remove();
      overlays.delete(page);
    }
    build();
    layout();
    for (const box of boxes.slice(shown)) io.observe(box);
    followFonts();
    drawHighlights();
    if (moved) {
      const now = boxes[at]?.getBoundingClientRect();
      if (now) scroller.scrollTop += now.top - top + into * now.height;
    }
    drawnAt.clear();
    sayPage();
    updateViewport();
    refresh();
    scheduleDetail();
    loadOutline();
  };

  return {
    grow,
    pages: {
      ...pages,
      goTo: (page) => goTo(page, null, true),
      goToLabel(text) {
        const page = placeOf(text);
        if (page === null) return false;
        goTo(page, null, true);
        return true;
      },
    },
    zoom: { ...zoomState, setScale, fit: () => setScale(1) },
    drag: {
      ...dragState,
      choose(mode) {
        choice = mode;
        updateDrag();
      },
    },
    outline: { ...outline, goTo: (entry) => goTo(entry.page, entry.offset, true) },
    viewport: onDemand(viewport, {
      start() {
        following = true;
        measureViewport();
        return () => void (following = false);
      },
      once: measureViewport,
    }),
    replace,
    redraw() {
      if (destroyed) return;
      commentLayer?.show(null);
      for (const remove of overlays.values()) remove();
      overlays.clear();
      // The picture on screen stays until the new one is drawn.
      drawnAt.clear();
      refresh();
      scheduleDetail();
    },
    highlight(items, current) {
      if (destroyed) return;
      highlights = { items, current };
      drawHighlights();
    },
    reveal,
    revealComments: (on) => commentLayer?.reveal(on),
    showComment(comment) {
      if (destroyed) return;
      if (comment) reveal(comment.page, comment.area, true);
      commentLayer?.show(comment);
    },
    localize(t, locale) {
      words = t;
      for (const { sign } of fontSigns.values()) if (sign.textContent) sign.textContent = t("pdf_font_loading");
      for (const a of content.querySelectorAll<HTMLElement>(".exav-viewer-pdf-link[data-page]")) nameLink(a);
      commentLayer?.localize(t, locale);
    },
    mark(matches, current) {
      if (destroyed) return;
      marks = { matches, current };
      drawMarks();
    },
    resize: measure,
    destroy() {
      destroyed = true;
      commentLayer?.destroy();
      clearTimeout(detailTimer);
      clearTimeout(wheelTimer);
      unfollowFonts();
      showFontWaits(new Set());
      io.disconnect();
      ro.disconnect();
      textEnds.destroy();
      document.removeEventListener("mousemove", onPanMove);
      document.removeEventListener("mouseup", onPanEnd);
      for (const c of [...canvases, ...details]) release(c);
      for (const remove of overlays.values()) remove();
      overlays.clear();
      root.remove();
    },
  };
}
