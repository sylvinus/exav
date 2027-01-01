import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { writable } from "../core/store.js";
import type { Controllers, FormatPlugin, PagesController, PicturesController, RasterOptions } from "../core/types.js";
import type { PrintOptions } from "../core/print.js";
import { ViewerProvider } from "./context.js";
import { ViewerBody } from "./ViewerBody.js";

const print = vi.hoisted(() => ({ run: null as unknown as (pictures: unknown, options: PrintOptions) => Promise<boolean> }));
vi.mock("../core/print.js", () => ({ printPictures: (pictures: unknown, options: PrintOptions) => print.run(pictures, options) }));

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let drawn: { page: number; options: RasterOptions; close: ReturnType<typeof vi.fn> }[];
let element: Element | null;
let goTo: ReturnType<typeof vi.fn>;
let pages: ReturnType<typeof writable<ReturnType<PagesController["get"]>>>;
let host: HTMLElement;
let done: () => Promise<void>;

const button = (label: string) => host.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`);
const screen = () => host.querySelector<HTMLElement>(".exav-viewer-present");
const said = () => screen()?.querySelector("[aria-live]")?.textContent;
const enter = (el: Element | null) =>
  act(async () => {
    element = el;
    document.dispatchEvent(new Event("fullscreenchange"));
  });

async function show(more: Partial<Controllers> = {}) {
  const pictures = {
    ...writable({ count: 3, space: "page" as const, paper: [[400, 300], [400, 300], [300, 600]] as const }),
    raster: vi.fn(async (page: number, options: RasterOptions) => {
      const close = vi.fn();
      drawn.push({ page, options, close });
      return { bitmap: { width: options.width, height: options.height, close } };
    }),
  } as unknown as PicturesController;
  const controllers: Controllers = { pages: { ...pages, goTo } as unknown as PagesController, pictures, ...more };
  const plugin: FormatPlugin = {
    id: "deck",
    match: { extensions: [".deck"] },
    capabilities: [],
    options: {},
    load: async () => ({
      mount(_, c) {
        c.status({ phase: "ready" });
        return { controllers, destroy: () => {} };
      },
    }),
  };
  host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[plugin]} locale="en">
        <ViewerBody file={{ id: "a", name: "a.deck", source: { bytes: new Uint8Array([1]) } }} />
      </ViewerProvider>,
    ),
  );
  done = async () => {
    await act(async () => root.unmount());
    host.remove();
  };
  return pictures;
}

beforeEach(() => {
  drawn = [];
  element = null;
  goTo = vi.fn();
  pages = writable<ReturnType<PagesController["get"]>>({ unit: "slide", current: 2, total: 3 });
  // Tells its size once, as a browser does.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(private seen: () => void) {}
      observe() {
        this.seen();
      }
      unobserve() {}
      disconnect() {}
    },
  );
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({ drawImage: vi.fn() } as never);
  Object.defineProperties(HTMLElement.prototype, { clientWidth: { configurable: true, get: () => 800 }, clientHeight: { configurable: true, get: () => 450 } });
  Object.defineProperties(document, {
    fullscreenEnabled: { configurable: true, get: () => true },
    fullscreenElement: { configurable: true, get: () => element },
    exitFullscreen: { configurable: true, value: vi.fn(async () => {}) },
  });
  HTMLElement.prototype.requestFullscreen = vi.fn(async () => {});
});
afterEach(async () => {
  await done();
  for (const k of ["fullscreenEnabled", "fullscreenElement", "exitFullscreen"]) delete (document as unknown as Record<string, unknown>)[k];
  for (const k of ["clientWidth", "clientHeight", "requestFullscreen"]) delete (HTMLElement.prototype as unknown as Record<string, unknown>)[k];
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Present", () => {
  it("shows the slides full screen, turned by keys, clicks and swipes, and goes back to the one it ended on", async () => {
    await show();
    await act(async () => button("Present")!.click());
    const s = screen()!;
    expect(vi.mocked(HTMLElement.prototype.requestFullscreen).mock.contexts[0]).toBe(s);
    expect(document.activeElement).toBe(s);
    await enter(s);
    expect(said()).toBe("Slide 2 / 3");
    // As large as the screen holds it, and the next one ahead.
    expect(drawn.map((d) => [d.page, d.options.width, d.options.height])).toEqual([[2, 600, 450], [3, 225, 450]]);
    const outside = vi.fn();
    host.addEventListener("keydown", outside);
    const key = (k: string) => act(async () => void s.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true })));
    await key(" ");
    expect(said()).toBe("Slide 3 / 3");
    expect(drawn.length).toBe(2);
    await key("ArrowRight");
    expect(said()).toBe("Slide 3 / 3");
    await key("Home");
    expect(said()).toBe("Slide 1 / 3");
    // Not kept away from the slide shown.
    expect(drawn.find((d) => d.page === 3)!.close).toHaveBeenCalledTimes(1);
    expect(outside).not.toHaveBeenCalled();
    const point = (type: string, x: number, pointerType: string, button = 0) =>
      act(async () => void s.dispatchEvent(Object.defineProperties(new MouseEvent(type, { clientX: x, button, bubbles: true }), { isPrimary: { value: true }, pointerType: { value: pointerType } })));
    await point("pointerdown", 100, "mouse");
    await point("pointerup", 100, "mouse");
    expect(said()).toBe("Slide 2 / 3");
    await point("pointerdown", 100, "mouse", 2);
    await point("pointerup", 100, "mouse", 2);
    expect(said()).toBe("Slide 2 / 3");
    await point("pointerdown", 100, "touch");
    await point("pointerup", 200, "touch");
    expect(said()).toBe("Slide 1 / 3");
    await enter(null);
    expect(screen()).toBeNull();
    expect(goTo).toHaveBeenLastCalledWith(1);
    expect(document.activeElement).toBe(button("Present"));
    expect(drawn.every((d) => d.close.mock.calls.length === 1)).toBe(true);
  });

  it("is for slides, and ends when the browser refuses the full screen", async () => {
    await show();
    vi.mocked(HTMLElement.prototype.requestFullscreen).mockRejectedValue(new TypeError("no"));
    await act(async () => button("Present")!.click());
    expect(screen()).toBeNull();
    await act(async () => pages.set({ unit: "page", current: 1, total: 3 }));
    expect(button("Present")).toBeNull();
  });
});

it("the speaker notes are below the slide, folded, and stay open from slide to slide", async () => {
  await show();
  const box = () => host.querySelector<HTMLDetailsElement>(".exav-viewer-slide-notes");
  expect(box()).toBeNull();
  const at = (current: number, notes?: string) => act(async () => pages.set({ unit: "slide", current, total: 3, ...(notes && { notes }) }));
  await at(1, "Say\nhello\u202e");
  expect(box()!.open).toBe(false);
  expect([...box()!.children].map((c) => c.textContent)).toEqual(["Speaker notes", "Say\nhello\u{fffd}"]);
  await act(async () => {
    box()!.open = true;
    box()!.dispatchEvent(new Event("toggle"));
  });
  await at(2);
  expect(box()).toBeNull();
  await at(3, "Bye");
  expect(box()!.open).toBe(true);
});

describe("the print button", () => {
  it("says how far it is, stops on a second press, and says when nothing was printed", async () => {
    const pictures = await show();
    let options!: PrintOptions;
    let end!: (done: boolean) => void;
    print.run = vi.fn((_, o) => ((options = o), new Promise<boolean>((resolve) => (end = resolve))));
    await act(async () => button("Print")!.click());
    expect(vi.mocked(print.run).mock.calls[0]![0]).toBe(pictures);
    const state = () => host.querySelector(".exav-viewer-print-state")?.textContent;
    await act(async () => options.onProgress!(2, 3));
    expect(state()).toBe("2 / 3");
    await act(async () => button("Cancel printing")!.click());
    expect(options.signal!.aborted).toBe(true);
    await act(async () => end(false));
    expect(state()).toBeUndefined();
    await act(async () => button("Print")!.click());
    expect(options.signal!.aborted).toBe(false);
    await act(async () => end(false));
    expect(state()).toBe("Nothing could be printed");
    expect(print.run).toHaveBeenCalledTimes(2);
  });

  it("waits for the rest of a document, and is not there for a 3D view", async () => {
    await show();
    await act(async () => pages.set({ unit: "page", current: 1, total: 3, more: true }));
    expect(button("Print")!.disabled).toBe(true);
    await done();
    await show({ pictures: { ...writable({ count: 1, space: "camera" as const }) } as unknown as PicturesController });
    expect(button("Print")).toBeNull();
  });
});
