import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { writable } from "../core/store.js";
import type { LoadedPdf } from "./engine.js";
import { createReader, READER_DEFAULTS } from "./reader.js";

beforeAll(() => {
  const observer = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  globalThis.ResizeObserver ??= observer;
  globalThis.IntersectionObserver ??= observer as unknown as typeof IntersectionObserver;
  // jsdom lays nothing out: the pages are put under each other here.
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (this: HTMLElement) {
    const at = [...document.querySelectorAll(".exav-viewer-pdf-page")].indexOf(this);
    return new DOMRect(0, Math.max(at, 0) * 800, 600, 800);
  });
});
afterAll(() => void vi.restoreAllMocks());

function fakeDoc(pages: number, more?: LoadedPdf["more"]): LoadedPdf {
  return {
    numPages: pages,
    ...(more && { more }),
    pageSize: async () => ({ width: 600, height: 800 }),
    pageAspect: async () => 0.75,
    renderPageToBlob: async () => new Blob(),
    renderPageRegion: async () => ({}) as ImageBitmap,
    renderPageTo: async () => true,
    cancelRender: () => {},
    setPriority: () => {},
    outline: async () => [],
    textLayer: () => ({ done: Promise.resolve(), cancel: () => {} }),
    links: async () => [],
    destination: async () => null,
    findText: async () => null,
    labels: async () => null,
    destroy: () => {},
  };
}

const sizes = (n: number) => Array.from({ length: n }, () => ({ width: 600, height: 800 }));

describe("the pages that come after the first ones", () => {
  it("are added without touching the boxes there", () => {
    const host = document.createElement("div");
    document.body.append(host);
    const reader = createReader(host, fakeDoc(3, writable(null)), sizes(3), READER_DEFAULTS, () => {});
    const boxes = () => [...host.querySelectorAll(".exav-viewer-pdf-page")];
    const first = boxes();
    expect(reader.pages.get()).toMatchObject({ total: 3, more: true });
    reader.grow(fakeDoc(5), sizes(5));
    expect(boxes()).toHaveLength(5);
    expect(boxes().slice(0, 3).every((box, i) => box === first[i])).toBe(true);
    expect(reader.pages.get()).toEqual({ unit: "page", current: 1, total: 5 });
    reader.destroy();
  });

  it("leave a page's selected text there, with links that lead where the new document says", async () => {
    vi.stubGlobal(
      "IntersectionObserver",
      class {
        constructor(private readonly said: (entries: unknown[]) => void) {}
        observe(target: Element) {
          queueMicrotask(() => this.said([{ target, isIntersecting: true }]));
        }
        unobserve() {}
        disconnect() {}
      },
    );
    const host = document.createElement("div");
    document.body.append(host);
    const doc = (pages: number, dest: string): LoadedPdf => ({
      ...fakeDoc(pages, pages === 1 ? writable(null) : undefined),
      textLayer: (_page, into) => {
        into.append(`text of ${dest}`);
        return { done: Promise.resolve(), cancel: () => {} };
      },
      links: async (page) => (page === 1 ? [{ dest, areas: [{ x: 0, y: 0, width: 1, height: 1 }] }] : []),
      destination: async (id) => (id === dest ? { pageNumber: pages, offset: 0 } : null),
    });
    const reader = createReader(host, doc(1, "early"), sizes(1), READER_DEFAULTS, () => {});
    const links = () => [...host.querySelectorAll<HTMLElement>(".exav-viewer-pdf-link")];
    await vi.waitFor(() => expect(links()[0]?.dataset.page).toBe("1"));
    const text = host.querySelector(".exav-viewer-pdf-text")!;
    // To the end of the body: jsdom's `containsNode` misses a node around the whole selection.
    window.getSelection()!.setBaseAndExtent(text, 0, document.body, document.body.childNodes.length);
    reader.grow(doc(5, "whole"), sizes(5));
    await vi.waitFor(() => expect(links().map((a) => a.dataset.page)).toEqual(["5"]));
    expect(host.querySelector(".exav-viewer-pdf-text")).toBe(text);
    expect(text.textContent).toContain("early");
    reader.destroy();
    vi.unstubAllGlobals();
  });
});
