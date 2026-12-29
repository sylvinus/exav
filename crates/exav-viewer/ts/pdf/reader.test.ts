import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { builtinTranslate, loadLanguage } from "../core/messages.js";
import type { LoadedPdf, PdfLink } from "./engine.js";
import { createReader, READER_DEFAULTS, type Reader, type ReaderOptions } from "./reader.js";

beforeAll(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  globalThis.IntersectionObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
    takeRecords() {
      return [];
    }
    root = null;
    rootMargin = "";
    thresholds = [];
  } as unknown as typeof IntersectionObserver;
});

/** A document that draws nothing and says what was asked of it. */
function fakeDoc(pages: number, log: string[] = [], links: PdfLink[] = []): LoadedPdf {
  return {
    numPages: pages,
    pageSize: async () => ({ width: 600, height: 800 }),
    pageAspect: async () => 0.75,
    renderPageToBlob: async () => new Blob(),
    renderPageRegion: async () => ({}) as ImageBitmap,
    renderPageTo: async () => true,
    cancelRender: () => void log.push("cancel"),
    setPriority: () => {},
    outline: async () => [],
    textLayer: () => ({ done: Promise.resolve(), cancel: () => {} }),
    links: async () => links,
    destination: async () => null,
    findText: async () => null,
    labels: async () => null,
    destroy: () => void log.push("destroy"),
  };
}

const sizes = (n: number) => Array.from({ length: n }, () => ({ width: 600, height: 800 }));

const open: Reader[] = [];
afterEach(() => open.splice(0).forEach((r) => r.destroy()));

function make(doc: LoadedPdf, over: Partial<ReaderOptions> = {}) {
  const host = document.createElement("div");
  document.body.append(host);
  const reader = createReader(host, doc, sizes(doc.numPages), { ...READER_DEFAULTS, ...over }, () => {});
  open.push(reader);
  const scroller = host.querySelector<HTMLElement>(".exav-viewer-pdf-scroller")!;
  // jsdom lays nothing out: the scroll position is a plain pair of numbers.
  let left = 0;
  let top = 0;
  // What the reader writes, since a browser empties the scroller when its content is replaced.
  const writes: { x: number[]; y: number[] } = { x: [], y: [] };
  Object.defineProperty(scroller, "clientWidth", { value: 800, configurable: true });
  Object.defineProperty(scroller, "clientHeight", { value: 600 });
  Object.defineProperty(scroller, "scrollLeft", {
    get: () => left,
    set: (v: number) => {
      left = v;
      writes.x.push(v);
    },
  });
  Object.defineProperty(scroller, "scrollTop", {
    get: () => top,
    set: (v: number) => {
      top = v;
      writes.y.push(v);
    },
  });
  const root = host.querySelector<HTMLElement>(".exav-viewer-pdf")!;
  const mouse = (type: string, x: number, y: number, target: EventTarget = scroller, init: MouseEventInit = {}) =>
    target.dispatchEvent(new MouseEvent(type, { clientX: x, clientY: y, bubbles: true, cancelable: true, ...init }));
  return { reader, host, scroller, root, mouse, writes, scrollTo: (x: number, y: number) => ((left = x), (top = y)) };
}

describe("the drag controller", () => {
  it("selects while the page fits, and offers the choice only once it is larger than the viewer", () => {
    const { reader, root } = make(fakeDoc(2));
    expect(reader.drag.get()).toEqual({ mode: "select", available: false });
    expect(root.dataset.drag).toBe("select");
    reader.zoom.setScale(2);
    expect(reader.drag.get()).toEqual({ mode: "pan", available: true });
    expect(root.dataset.drag).toBe("pan");
    reader.drag.choose("select");
    expect(reader.drag.get()).toEqual({ mode: "select", available: true });
    reader.drag.choose("pan");
    reader.zoom.fit();
    expect(reader.drag.get()).toEqual({ mode: "select", available: false });
  });

  it("starts in the mode the plugin option names", () => {
    const { reader } = make(fakeDoc(1), { drag: "select" });
    reader.zoom.setScale(2);
    expect(reader.drag.get()).toEqual({ mode: "select", available: true });
  });
});

describe("dragging with the mouse", () => {
  it("pans the page when zoomed, and the press starts no text selection", () => {
    const { reader, scroller, mouse, scrollTo, host } = make(fakeDoc(2));
    reader.zoom.setScale(2);
    scrollTo(100, 200);
    const text = document.createElement("span");
    text.className = "exav-viewer-pdf-text";
    host.querySelector(".exav-viewer-pdf-page")!.append(text);
    const selecting = vi.fn();
    host.addEventListener("mousedown", selecting);
    const press = mouse("mousedown", 50, 50, text);
    // Handled before anything below it, and not left to the browser (which would select).
    expect(press).toBe(false);
    expect(selecting).not.toHaveBeenCalled();
    mouse("mousemove", 30, 20, document.body);
    expect([scroller.scrollLeft, scroller.scrollTop]).toEqual([120, 230]);
    mouse("mousemove", 80, 90, document.body);
    expect([scroller.scrollLeft, scroller.scrollTop]).toEqual([70, 160]);
    mouse("mouseup", 80, 90, document.body);
    // Released: moving no longer scrolls.
    mouse("mousemove", 0, 0, document.body);
    expect([scroller.scrollLeft, scroller.scrollTop]).toEqual([70, 160]);
  });

  it("leaves the press to the browser when the page fits, or when the user chose to select", () => {
    const fits = make(fakeDoc(1));
    expect(fits.mouse("mousedown", 5, 5)).toBe(true);
    const chosen = make(fakeDoc(1));
    chosen.reader.zoom.setScale(2);
    chosen.reader.drag.choose("select");
    expect(chosen.mouse("mousedown", 5, 5)).toBe(true);
    // Nor another button than the main one.
    const other = make(fakeDoc(1));
    other.reader.zoom.setScale(2);
    expect(other.mouse("mousedown", 5, 5, other.scroller, { button: 2 })).toBe(true);
    // Nor the scrollbars, which are at the edge of the scroller's client area (800 by 600 here).
    expect(other.mouse("mousedown", 805, 5)).toBe(true);
    expect(other.mouse("mousedown", 5, 605)).toBe(true);
    expect(other.mouse("mousedown", 5, 5)).toBe(false);
  });

  it("does not follow the link under the pointer when a drag ends on it, but follows a plain click", () => {
    const links: PdfLink[] = [{ url: "https://example.test/", areas: [{ x: 0, y: 0, width: 1, height: 1 }] }];
    const open_ = vi.spyOn(window, "open").mockImplementation(() => null);
    const { reader, scroller, mouse, host } = make(fakeDoc(1, [], links), {});
    reader.zoom.setScale(2);
    return (async () => {
      // The overlay of a near page is made when the page is: let it be.
      await new Promise((r) => setTimeout(r, 0));
      const link = host.querySelector<HTMLElement>(".exav-viewer-pdf-link");
      if (!link) throw new Error("no link overlay");
      // A drag, then the click it ends with.
      mouse("mousedown", 10, 10, link);
      mouse("mousemove", 40, 40, document.body);
      mouse("mouseup", 40, 40, document.body);
      link.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
      expect(open_).not.toHaveBeenCalled();
      // A click with no drag before it.
      await new Promise((r) => setTimeout(r, 5));
      mouse("mousedown", 10, 10, link);
      mouse("mouseup", 10, 10, document.body);
      link.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
      expect(open_).toHaveBeenCalledTimes(1);
      expect(scroller).toBeTruthy();
    })();
  });
});

describe("page labels", () => {
  const labelled = (names: string[] | null): LoadedPdf => ({ ...fakeDoc(3), labels: async () => names });
  const turn = () => new Promise((r) => setTimeout(r, 0));

  it("are said with the page, and go to a page by its label before its number", async () => {
    const { reader, scroller } = make(labelled(["i", "2", "A-1"]));
    const scrollTo = vi.fn();
    scroller.scrollTo = scrollTo;
    await turn();
    // jsdom lays nothing out: every box is at the top, and the last is the current one.
    expect(reader.pages.get()).toEqual({ unit: "page", current: 3, total: 3, label: "A-1" });
    const went = (text: string) => {
      scrollTo.mockClear();
      reader.pages.goToLabel!(text);
      return scrollTo.mock.calls.length;
    };
    expect(went("a-1")).toBe(1);
    expect(went("3")).toBe(1);
    expect(went("nothing")).toBe(0);
    expect(went("4")).toBe(0);
    expect([reader.pages.goToLabel!("2"), reader.pages.goToLabel!("nothing"), reader.pages.goToLabel!(" ")]).toEqual([true, false, false]);
  });

  it("are not said where they are the pages' places", async () => {
    const { reader } = make(labelled(["1", "2", "3"]));
    await turn();
    expect(reader.pages.get()).not.toHaveProperty("label");
  });
});

describe("a link's named action", () => {
  it("give a link to an address a name to read out", async () => {
    const { host } = make(fakeDoc(1, [], [{ url: "https://example.test/", areas: [{ x: 0, y: 0, width: 1, height: 1 }] }]));
    await new Promise((r) => setTimeout(r, 0));
    expect(host.querySelector(".exav-viewer-pdf-link")!.getAttribute("aria-label")).toBe("https://example.test/");
  });

  it("names a link to a page by that page, in the language given", async () => {
    const areas = [{ x: 0, y: 0, width: 1, height: 1 }];
    const doc = fakeDoc(12, [], [{ dest: "end", areas }, { dest: "gone", areas }, { action: "next", areas }]);
    doc.destination = async (dest) => (dest === "end" ? { pageNumber: 12, offset: null } : null);
    const { host, reader } = make(doc);
    await new Promise((r) => setTimeout(r, 0));
    const names = () => [...host.querySelector(".exav-viewer-pdf-page")!.querySelectorAll(".exav-viewer-pdf-link")].map((a) => a.getAttribute("aria-label"));
    expect(names()).toEqual(["Page 12", null, "Page 2"]);
    await loadLanguage("de");
    reader.localize(builtinTranslate("de"), "de");
    expect(names()).toEqual(["Seite 12", null, "Seite 2"]);
  });

  it("moves among the pages from the one in view, and stops at the ends", async () => {
    const areas = [{ x: 0, y: 0, width: 1, height: 1 }];
    const links: PdfLink[] = (["next", "prev", "first", "last"] as const).map((action) => ({ action, areas }));
    const { host, scroller } = make(fakeDoc(3, [], links));
    const scrollTo = vi.fn();
    scroller.scrollTo = scrollTo;
    // Pages 1,000 px apart, the view on the second.
    scroller.scrollTop = 1000;
    host.querySelectorAll<HTMLElement>(".exav-viewer-pdf-page").forEach((box, i) => {
      box.getBoundingClientRect = () => ({ top: i * 1000 - scroller.scrollTop, height: 800 }) as DOMRect;
    });
    await new Promise((r) => setTimeout(r, 0));
    const found = host.querySelector(".exav-viewer-pdf-page")!.querySelectorAll<HTMLElement>(".exav-viewer-pdf-link");
    const to = [...found].map((link) => {
      link.click();
      return (scrollTo.mock.lastCall![0] as ScrollToOptions).top;
    });
    expect(to).toEqual([2000, 0, 0, 2000]);
  });
});

describe("the find's marks", () => {
  it("are drawn on the pages near the view only, the current one outlined", () => {
    const { reader, host } = make(fakeDoc(3));
    const box = { x: 0.1, y: 0.2, width: 0.3, height: 0.05 };
    reader.mark(
      new Map([
        [1, [[box], [box]]],
        [3, [[box]]],
      ]),
      { page: 1, index: 1 },
    );
    const pages = [...host.querySelectorAll(".exav-viewer-pdf-page")];
    expect(pages.map((p) => p.querySelectorAll(".exav-viewer-find-box").length)).toEqual([2, 0, 0]);
    expect([...pages[0]!.querySelectorAll(".exav-viewer-find-match")].map((m) => m.classList.contains("exav-viewer-find-current"))).toEqual([false, true]);
  });
});

describe("the viewport", () => {
  /**
   * A reader with page 1 scrolled up by 200 in an 800 x 600 viewer. jsdom lays
   * nothing out, so the boxes report fixed rectangles; `reads` counts the
   * viewer's width being read, which only the viewport does.
   */
  function measured() {
    const m = make(fakeDoc(3));
    const rect = (l: number, t: number, w: number, h: number) => ({ left: l, top: t, width: w, height: h, right: l + w, bottom: t + h, x: l, y: t }) as DOMRect;
    m.scroller.getBoundingClientRect = () => rect(0, 0, 800, 600);
    const boxes = [...m.host.querySelectorAll<HTMLElement>(".exav-viewer-pdf-page")];
    boxes[0]!.getBoundingClientRect = () => rect(100, -200, 600, 800);
    boxes[1]!.getBoundingClientRect = () => rect(100, 620, 600, 800);
    boxes[2]!.getBoundingClientRect = () => rect(100, 1440, 600, 800);
    const reads = vi.fn(() => 800);
    Object.defineProperty(m.scroller, "clientWidth", { get: reads, configurable: true });
    return { ...m, reads };
  }
  const scroll = (scroller: HTMLElement) => scroller.dispatchEvent(new Event("scroll"));
  const view = { space: "page", page: 1, region: { x: 0, y: 200 / 800, width: 1, height: 600 / 800 } };

  it("is not measured by a reader that does not use it", () => {
    const { reader, scroller, reads } = measured();
    scroll(scroller);
    reader.zoom.setScale(2);
    expect(reads).not.toHaveBeenCalled();
  });

  it("is measured while followed, at each scroll, and no more once the last listener left", () => {
    const { reader, scroller, reads } = measured();
    const stop = reader.viewport.subscribe(() => {});
    const other = reader.viewport.subscribe(() => {});
    expect(reads).toHaveBeenCalled();
    expect(reader.viewport.get()).toEqual(view);
    const calls = reads.mock.calls.length;
    scroll(scroller);
    expect(reads.mock.calls.length).toBeGreaterThan(calls);
    stop();
    const kept = reads.mock.calls.length;
    scroll(scroller);
    expect(reads.mock.calls.length).toBeGreaterThan(kept);
    other();
    const left = reads.mock.calls.length;
    scroll(scroller);
    reader.zoom.setScale(2);
    expect(reads.mock.calls.length).toBe(left);
  });

  it("is measured for each read with no listener, which has the current view", () => {
    const { reader, scroller, reads } = measured();
    expect(reader.viewport.get()).toEqual(view);
    const once = reads.mock.calls.length;
    expect(once).toBeGreaterThan(0);
    scroll(scroller);
    expect(reads.mock.calls.length).toBe(once);
    expect(reader.viewport.get()).toEqual(view);
    expect(reads.mock.calls.length).toBe(2 * once);
  });
});

describe("the order pages are drawn in", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says which drawings are in view as the pages are scrolled", () => {
    let report: (entries: { target: Element; isIntersecting: boolean }[]) => void = () => {};
    vi.stubGlobal(
      "IntersectionObserver",
      class {
        constructor(callback: typeof report) {
          report = callback;
        }
        observe() {}
        disconnect() {}
      },
    );
    const said = new Map<HTMLCanvasElement, string>();
    const { host, scroller } = make({ ...fakeDoc(3), setPriority: (canvas, priority) => void said.set(canvas, priority) });
    const rect = (top: number) => ({ left: 0, top, right: 600, bottom: top + 800, width: 600, height: 800 }) as DOMRect;
    const boxes = [...host.querySelectorAll<HTMLElement>(".exav-viewer-pdf-page")];
    let scrolled = 0;
    scroller.getBoundingClientRect = () => rect(0);
    boxes.forEach((box, i) => (box.getBoundingClientRect = () => rect((i - scrolled) * 812)));
    report(boxes.map((target) => ({ target, isIntersecting: true })));
    const priorities = () => boxes.map((box) => said.get(box.querySelector("canvas")!));
    expect(priorities()).toEqual(["screen", "near", "near"]);
    scrolled = 2;
    scroller.dispatchEvent(new Event("scroll"));
    expect(priorities()).toEqual(["near", "near", "screen"]);
  });

  it("asks for the pages in view first, as on screen, then for those near", () => {
    let report: (entries: { target: Element; isIntersecting: boolean }[]) => void = () => {};
    vi.stubGlobal(
      "IntersectionObserver",
      class {
        constructor(callback: typeof report) {
          report = callback;
        }
        observe() {}
        disconnect() {}
      },
    );
    const asked: [number, string | undefined][] = [];
    const doc: LoadedPdf = {
      ...fakeDoc(4),
      renderPageTo: async (_canvas, page, _width, _region, priority) => (asked.push([page, priority]), true),
    };
    const { host, scroller, reader } = make(doc);
    const rect = (top: number) => ({ left: 0, top, right: 600, bottom: top + 800, width: 600, height: 800 }) as DOMRect;
    const boxes = [...host.querySelectorAll<HTMLElement>(".exav-viewer-pdf-page")];
    // Scrolled to the third page: two above the view, one below.
    scroller.getBoundingClientRect = () => ({ left: 0, top: 0, right: 800, bottom: 600, width: 800, height: 600 }) as DOMRect;
    boxes.forEach((box, i) => (box.getBoundingClientRect = () => rect((i - 2) * 812)));
    reader.zoom.setScale(0.5);
    asked.length = 0;
    report(boxes.map((target) => ({ target, isIntersecting: true })));
    // Page 1 was asked for at this width already.
    expect(asked).toEqual([
      [3, "screen"],
      [2, "near"],
      [4, "near"],
    ]);
  });
});

describe("the sharp picture of a page past its bitmap's limit", () => {
  afterEach(() => void vi.useRealTimers());

  it("is given back when it is no longer wanted before it is drawn", async () => {
    vi.useFakeTimers();
    const asked: HTMLCanvasElement[] = [];
    const cancelled: HTMLCanvasElement[] = [];
    const doc = fakeDoc(1);
    doc.renderPageTo = (canvas, _page, _width, region) => (region && asked.push(canvas), new Promise(() => {}));
    doc.cancelRender = (canvas) => void cancelled.push(canvas);
    const { reader, host, scroller } = make(doc, { pageMaxPixels: 1_000_000 });
    const page = host.querySelector(".exav-viewer-pdf-page")!;
    const at = (el: Element, height: number) => vi.spyOn(el, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 800, height));
    at(scroller, 600);
    at(page, 1000);
    // A first time, which leaves its canvas empty.
    for (const scale of [4, 1]) {
      reader.zoom.setScale(scale);
      vi.advanceTimersByTime(1000);
    }
    asked.length = cancelled.length = 0;
    reader.zoom.setScale(4);
    vi.advanceTimersByTime(1000);
    expect(asked).toHaveLength(1);
    expect(cancelled).not.toContain(asked[0]);
    // Its own bitmap is sharp again.
    reader.zoom.setScale(1);
    vi.advanceTimersByTime(1000);
    expect(cancelled).toContain(asked[0]);
  });
});

describe("replacing the document", () => {
  it("shows the new pages at the same zoom and scroll position, frees the old document's renders, and follows the new page count", () => {
    const log: string[] = [];
    const { reader, host, scrollTo, scroller, writes } = make(fakeDoc(3, log));
    reader.zoom.setScale(2);
    scrollTo(40, 500);
    const before = host.querySelectorAll(".exav-viewer-pdf-page").length;
    expect(before).toBe(3);
    writes.x.length = writes.y.length = log.length = 0;
    reader.replace(fakeDoc(5), sizes(5));
    expect(host.querySelectorAll(".exav-viewer-pdf-page")).toHaveLength(5);
    expect(reader.zoom.get().scale).toBe(2);
    // Put back where it was, after the new pages are laid out.
    expect([scroller.scrollLeft, scroller.scrollTop]).toEqual([40, 500]);
    expect([writes.x.at(-1), writes.y.at(-1)]).toEqual([40, 500]);
    expect(reader.pages.get()?.total).toBe(5);
    // The old document's bitmaps were released through it, before the swap.
    expect(log).toContain("cancel");
    // The mode stays too.
    expect(reader.drag.get()).toEqual({ mode: "pan", available: true });
  });

  it("names the scrolled area after the file, and after the one that replaces it", () => {
    const { reader, scroller } = make(fakeDoc(1), { name: "report.pdf" });
    const named = () => [scroller.getAttribute("role"), scroller.getAttribute("aria-label")];
    expect(named()).toEqual(["region", "report.pdf"]);
    reader.replace(fakeDoc(1), sizes(1), "other.pdf");
    expect(named()).toEqual(["region", "other.pdf"]);
  });

  it("reads the new document's outline, and the new pages' links", async () => {
    const { reader, host } = make(fakeDoc(1));
    const next = fakeDoc(1, [], [{ url: "https://example.test/new", areas: [{ x: 0, y: 0, width: 0.5, height: 0.1 }] }]);
    next.outline = async () => [{ title: "Intro", pageNumber: 1, depth: 0, offset: null }];
    reader.replace(next, sizes(1));
    await new Promise((r) => setTimeout(r, 0));
    expect(reader.outline.get()).toEqual([{ title: "Intro", page: 1, depth: 0, offset: null }]);
    expect(host.querySelector<HTMLAnchorElement>(".exav-viewer-pdf-link")?.href).toBe("https://example.test/new");
  });
});

describe("highlights", () => {
  const shown = (id: string, page: number, rects: { x: number; y: number; width: number; height: number }[], more: object = {}) => ({ id, state: "shown" as const, page, rects, ...more });

  it("draws each highlight over its page, in fractions of it, under the text layer, named for assistive technology", () => {
    const { reader, host } = make(fakeDoc(3));
    reader.highlight([shown("a", 2, [{ x: 0.1, y: 0.2, width: 0.3, height: 0.05 }], { label: "Price", color: "#ff0000" }), shown("b", 2, [{ x: 0.5, y: 0.5, width: 0.1, height: 0.1 }])], "a");
    const page = host.querySelectorAll(".exav-viewer-pdf-page")[1]!;
    const groups = page.querySelectorAll<HTMLElement>(".exav-viewer-highlight");
    expect(groups).toHaveLength(2);
    const [a, b] = [...groups];
    expect(a!.getAttribute("role")).toBe("img");
    expect(a!.getAttribute("aria-label")).toBe("Price");
    expect(a!.classList.contains("exav-viewer-highlight-current")).toBe(true);
    expect(a!.style.getPropertyValue("--exav-viewer-highlight")).toBe("#ff0000");
    expect(b!.getAttribute("aria-hidden")).toBe("true");
    const box = a!.querySelector<HTMLElement>(".exav-viewer-highlight-box")!;
    expect([box.style.left, box.style.top, box.style.width, box.style.height]).toEqual(["10%", "20%", "30%", "5%"]);
    // After the drawing: the text layer, added later, lies above it.
    expect(page.querySelector(".exav-viewer-pdf-detail")!.nextElementSibling!.className).toBe("exav-viewer-highlights");
    expect(host.querySelectorAll(".exav-viewer-pdf-page")[0]!.querySelector(".exav-viewer-highlights")).toBeNull();
  });

  it("draws only what is shown, and redraws in place of what was", () => {
    const { reader, host } = make(fakeDoc(2));
    reader.highlight([shown("a", 1, [{ x: 0, y: 0, width: 0.1, height: 0.1 }]), { id: "b", state: "pending", page: null, rects: [] }], null);
    expect(host.querySelectorAll(".exav-viewer-highlight")).toHaveLength(1);
    reader.highlight([shown("c", 2, [{ x: 0, y: 0, width: 0.1, height: 0.1 }])], null);
    expect([...host.querySelectorAll<HTMLElement>(".exav-viewer-highlight")].map((g) => g.dataset.highlight)).toEqual(["c"]);
  });

  it("keeps them over the new pages of a replaced document", () => {
    const { reader, host } = make(fakeDoc(2));
    reader.highlight([shown("a", 2, [{ x: 0, y: 0, width: 0.1, height: 0.1 }])], null);
    reader.replace(fakeDoc(2), sizes(2));
    expect(host.querySelectorAll(".exav-viewer-pdf-page")[1]!.querySelector(".exav-viewer-highlight")).not.toBeNull();
  });

  it("brings a highlight to the middle of the view", () => {
    const { reader, host, scroller } = make(fakeDoc(3));
    const scrollTo = vi.fn();
    scroller.scrollTo = scrollTo as typeof scroller.scrollTo;
    scroller.getBoundingClientRect = () => ({ top: 0, left: 0, right: 800, bottom: 600, width: 800, height: 600 }) as DOMRect;
    // The third page 2000px down, 1000 by 1000.
    const page = host.querySelectorAll<HTMLElement>(".exav-viewer-pdf-page")[2]!;
    page.getBoundingClientRect = () => ({ top: 2000, left: 0, right: 1000, bottom: 3000, width: 1000, height: 1000 }) as DOMRect;
    reader.reveal(3, { x: 0.5, y: 0.5, width: 0.1, height: 0.1 }, true);
    // Its middle (2550, 550) at the middle of the 800 by 600 view.
    expect(scrollTo).toHaveBeenLastCalledWith({ top: 2550 - 300, left: 550 - 400, behavior: "smooth" });
    // Taller than the view: its top, a little below the view's.
    reader.reveal(3, { x: 0, y: 0.1, width: 1, height: 0.8 }, false);
    expect(scrollTo).toHaveBeenLastCalledWith({ top: 2100 - 12, left: 0, behavior: "auto" });
  });

  it("brings it back into view when the pages are laid out at another width, until the user moves the view", () => {
    const { reader, scroller } = make(fakeDoc(3));
    const scrollTo = vi.fn();
    scroller.scrollTo = scrollTo as typeof scroller.scrollTo;
    const width = (w: number) => Object.defineProperty(scroller, "clientWidth", { value: w, configurable: true });
    reader.reveal(3, { x: 0.5, y: 0.5, width: 0.1, height: 0.1 }, false);
    expect(scrollTo).toHaveBeenCalledTimes(1);
    width(600);
    reader.resize();
    expect(scrollTo).toHaveBeenCalledTimes(2);
    scroller.dispatchEvent(new WheelEvent("wheel"));
    width(700);
    reader.resize();
    expect(scrollTo).toHaveBeenCalledTimes(2);
  });
});
