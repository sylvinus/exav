import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { writable } from "../core/store.js";
import type { Controllers, FindController, FormatPlugin, CommentsController, CommentsState, OutlineEntry, PagesController } from "../core/types.js";
import { ViewerProvider } from "./context.js";
import { ViewerBody } from "./ViewerBody.js";
import { ViewerDialog } from "./ViewerDialog.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

beforeEach(() => vi.stubGlobal("innerWidth", 1400));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const file = { id: "f", name: "f.fake", source: { bytes: new Uint8Array([1]) } };

/** A format with these controllers, and a surface that takes the focus. */
const plugin = (controllers: Controllers): FormatPlugin => ({
  id: "fake",
  match: { extensions: [".fake"] },
  capabilities: [],
  options: {},
  load: async () => ({
    mount(host, c) {
      const surface = document.createElement("div");
      surface.tabIndex = 0;
      surface.className = "fake-surface";
      host.append(surface);
      c.controllers(controllers);
      c.status({ phase: "ready" });
      return { controllers, destroy: () => {} };
    },
  }),
});

function finder() {
  const find: FindController = {
    ...writable({ query: "", count: 0, current: -1, capped: false }),
    setQuery: vi.fn(),
    next: vi.fn(),
    prev: vi.fn(),
    takeKey: vi.fn(),
  };
  return find;
}

const entry = (title: string): OutlineEntry => ({ title, page: 1, depth: 0, offset: null });

function commented() {
  const comment = { id: "2.0", page: 2, type: "Text", author: "Ada", date: "", text: "look\nhere", area: null, replies: [] };
  const store = writable<CommentsState>({ items: [comment], open: null, reading: false, capped: true });
  let followers = 0;
  const comments: CommentsController = {
    get: store.get,
    subscribe: (listener) => {
      followers++;
      const stop = store.subscribe(listener);
      return () => {
        followers--;
        stop();
      };
    },
    open: vi.fn(),
    read: vi.fn(),
    localize: vi.fn(),
  };
  return { comments, followers: () => followers };
}

async function show(controllers: Controllers, props: { findKey?: boolean } = {}, dialog = false) {
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[plugin(controllers)]}>
        {dialog ? <ViewerDialog items={[{ ...file, title: "F" }]} index={0} onIndexChange={() => {}} {...props} /> : <ViewerBody file={file} {...props} />}
      </ViewerProvider>,
    ),
  );
  const q = <T extends Element>(selector: string) => host.querySelector<T>(selector);
  /** Presses Ctrl+F on `target`; whether the browser's find was stopped. */
  const ctrlF = async (target: Element) => {
    const event = new KeyboardEvent("keydown", { key: "f", code: "KeyF", ctrlKey: true, bubbles: true, cancelable: true });
    await act(async () => void target.dispatchEvent(event));
    return event.defaultPrevented;
  };
  return {
    host,
    q,
    ctrlF,
    surface: () => q<HTMLElement>(".fake-surface")!,
    input: () => q<HTMLInputElement>(".exav-viewer-find input"),
    done: async () => (await act(async () => root.unmount()), host.remove()),
  };
}

describe("the side panel of a document with an outline", () => {
  const outline = (list: OutlineEntry[]) => {
    const state = writable<readonly OutlineEntry[]>(list);
    return { state, controller: { ...state, goTo: vi.fn() } };
  };

  it("is folded without two sections, opens when they come, and stays as the person left it", async () => {
    const o = outline([]);
    const ui = await show({ outline: o.controller, find: finder() });
    const toggle = () => ui.q<HTMLButtonElement>(".exav-viewer-tool-end button[aria-expanded]")!;
    expect(ui.q(".exav-viewer-rail")).toBeNull();
    expect(toggle().getAttribute("aria-label")).toBe("Find in the document");
    await act(async () => o.state.set([entry("One"), entry("Two")]));
    expect(ui.q(".exav-viewer-rail")).not.toBeNull();
    await act(async () => toggle().click());
    await act(async () => o.state.set([entry("One"), entry("Two"), entry("Three")]));
    expect(ui.q(".exav-viewer-rail")).toBeNull();
    await act(async () => toggle().click());
    await act(async () => o.state.set([]));
    expect(ui.q(".exav-viewer-rail")).not.toBeNull();
    await ui.done();
  });
});

it("slides and sheets have a find and no outline: the same panel, folded at first", async () => {
  const ui = await show({ find: finder() });
  const toggle = ui.q<HTMLButtonElement>(".exav-viewer-tool-end button[aria-expanded]")!;
  expect(toggle.getAttribute("aria-label")).toBe("Find in the document");
  expect(ui.input()).toBeNull();
  await act(async () => toggle.click());
  expect(ui.input()).not.toBeNull();
  await ui.done();
});

describe("a PDF's comments in the panel", () => {
  const outline = () => ({ ...writable<readonly OutlineEntry[]>([]), goTo: vi.fn() });

  it("are read only while the panel is open, listed by page, and open on the page", async () => {
    const n = commented();
    const ui = await show({ outline: outline(), find: finder(), comments: n.comments });
    expect(n.followers()).toBe(0);
    expect(n.comments.localize).toHaveBeenCalled();
    await act(async () => ui.q<HTMLButtonElement>(".exav-viewer-tool-end button[aria-expanded]")!.click());
    expect(n.followers()).toBeGreaterThan(0);
    const list = ui.q(".exav-viewer-comments")!;
    expect(list.querySelector('[role="group"]')!.getAttribute("aria-label")).toBe("Page 2");
    const item = list.querySelector<HTMLButtonElement>(".exav-viewer-comment-entry")!;
    expect(item.textContent).toBe("Ada look here");
    expect(list.textContent).toContain("Not all comments are listed.");
    await act(async () => item.click());
    expect(n.comments.open).toHaveBeenLastCalledWith("2.0");
    // A press outside the pages and the list closes the box; in the list it does not.
    const press = (on: Element) => act(async () => void on.dispatchEvent(new MouseEvent("pointerdown", { bubbles: true, composed: true })));
    vi.mocked(n.comments.open).mockClear();
    await press(item);
    await press(ui.surface());
    expect(n.comments.open).not.toHaveBeenCalled();
    await press(document.body);
    expect(n.comments.open).toHaveBeenCalledWith(null);
    await ui.done();
  });
});

describe("Ctrl+F in the viewer", () => {
  it("opens the folded panel on the find box with its text selected, then is the browser's", async () => {
    const find = finder();
    const o = { ...writable<readonly OutlineEntry[]>([]), goTo: vi.fn() };
    const ui = await show({ outline: o, find });
    ui.surface().focus();
    expect(ui.input()).toBeNull();
    expect(await ui.ctrlF(ui.surface())).toBe(true);
    const input = ui.input()!;
    expect(document.activeElement).toBe(input);
    input.value = "word";
    input.blur();
    ui.surface().focus();
    expect(await ui.ctrlF(ui.surface())).toBe(true);
    expect([input.selectionStart, input.selectionEnd]).toEqual([0, 4]);
    expect(await ui.ctrlF(input)).toBe(false);
    expect(find.takeKey).toHaveBeenCalledWith(true);
    await ui.done();
    expect(find.takeKey).toHaveBeenLastCalledWith(false);
  });

  it("is left to the browser with the focus outside the viewer, without a find, or turned off", async () => {
    const outside = document.createElement("button");
    document.body.append(outside);
    const ui = await show({ find: finder() });
    outside.focus();
    // As a key handed back by a frame: on the viewer, the focus elsewhere.
    expect(await ui.ctrlF(ui.surface())).toBe(false);
    await ui.done();
    for (const [controllers, props] of [
      [{}, {}],
      [{ find: finder() }, { findKey: false }],
    ] as const) {
      const other = await show(controllers, props);
      other.surface().focus();
      expect(await other.ctrlF(other.surface())).toBe(false);
      await other.done();
    }
    outside.remove();
  });

  it("counts the focus anywhere in a dialog", async () => {
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
      this.open = true;
    };
    HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) {
      this.open = false;
    };
    const ui = await show({ find: finder() }, {}, true);
    const close = ui.q<HTMLButtonElement>('button[aria-label="Close"]')!;
    close.focus();
    expect(await ui.ctrlF(close)).toBe(true);
    expect(document.activeElement).toBe(ui.input());
    await ui.done();
  });
});

describe("the page box", () => {
  const pager = (total: number, found: boolean) => {
    const pages: PagesController = { ...writable({ unit: "page" as const, current: 1, total }), goTo: vi.fn(), goToLabel: vi.fn(() => found) };
    return pages;
  };
  // The tools are there beside the zoom.
  const zoom = { ...writable({ scale: 1, min: 1, max: 4 }), setScale: vi.fn(), fit: vi.fn() };

  it("is there for two pages or more without labels, and says what names no page", async () => {
    const pages = pager(210, false);
    const ui = await show({ pages, zoom });
    const box = () => ui.q<HTMLInputElement>(".exav-viewer-page-box")!;
    expect(box().value).toBe("1 of 210");
    await act(async () => box().focus());
    expect(box().value).toBe("1");
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    await act(async () => {
      set.call(box(), "900");
      box().dispatchEvent(new Event("input", { bubbles: true }));
    });
    await act(async () => void box().dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })));
    expect(pages.goToLabel).toHaveBeenCalledWith("900");
    expect(ui.q('[role="status"].exav-viewer-sr')!.textContent).toBe("No page 900");
    await act(async () => box().focus());
    expect(ui.q('[role="status"].exav-viewer-sr')!.textContent).toBe("");
    await ui.done();
  });

  it("is not there for a single page without a label", async () => {
    const ui = await show({ pages: pager(1, true), zoom });
    expect(ui.q(".exav-viewer-page-box")).toBeNull();
    await ui.done();
  });
});
