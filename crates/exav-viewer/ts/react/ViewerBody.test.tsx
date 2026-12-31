import { act, StrictMode, useRef } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { writable } from "../core/store.js";
import type { FormatPlugin, CommentsState, SheetsController, Status, Warning } from "../core/types.js";
import { createViewer } from "../core/viewer.js";
import { loadLanguage } from "../core/messages.js";
import { ViewerProvider } from "./context.js";
import { useFullscreen, usePanel } from "./hooks.js";
import { ViewerBody } from "./ViewerBody.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
// jsdom has none.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const plugin: FormatPlugin = {
  id: "fake",
  match: { extensions: [".fake"] },
  capabilities: [],
  options: {},
  load: async () => ({
    mount(host, c) {
      host.textContent = c.file.id;
      c.status({ phase: "ready" });
      return { controllers: {}, destroy: () => {} };
    },
  }),
};

const file = (id: string) => ({ id, name: `${id}.fake`, source: { bytes: new Uint8Array([1]) } });

afterEach(() => vi.restoreAllMocks());

it("a language in a file of its own is loaded for the locale, and lays the UI out its way", async () => {
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  const show = (locale?: string) =>
    act(async () => {
      root.render(
        <ViewerProvider plugins={[plugin]} {...(locale && { locale })}>
          <ViewerBody file={{ id: "z", name: "z.fake", source: null }} />
        </ViewerProvider>,
      );
      if (locale) await loadLanguage(locale);
    });
  const body = () => host.querySelector(".exav-viewer-body")!;
  await show("ar-YE");
  const { default: arabic } = await import("../core/locales/ar.js");
  expect(body().textContent).toBe((arabic as Record<string, string>).unavailable_offline);
  expect(body().getAttribute("dir")).toBe("rtl");
  // The document scrolls and is drawn from its left whatever the language.
  expect(host.querySelector(".exav-viewer-surface")!.getAttribute("dir")).toBe("ltr");
  await show("fr");
  expect(body().getAttribute("dir")).toBe("ltr");
  // Without a locale, the page's.
  await show();
  expect(body().hasAttribute("dir")).toBe(false);
  await act(async () => root.unmount());
  host.remove();
});

// An arrow with an expression body returns what it computes; returned from an
// effect, React took it for the cleanup and threw when the next status came.
it("a status callback that returns a value is only called", async () => {
  const log: [string, Status["phase"]][] = [];
  const errors: unknown[] = [];
  vi.spyOn(console, "error").mockImplementation((...a) => void errors.push(a));
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host, { onUncaughtError: (e) => void errors.push(e) });
  const render = (id: string) =>
    root.render(
      <ViewerProvider plugins={[plugin]}>
        <ViewerBody file={file(id)} onStatus={(s) => log.push([id, s.phase])} onPages={() => 42} />
      </ViewerProvider>,
    );
  await act(async () => render("a"));
  await act(async () => render("b"));
  await act(async () => root.unmount());
  expect(errors).toEqual([]);
  expect(log).toContainEqual(["a", "ready"]);
  expect(log).toContainEqual(["b", "ready"]);
  host.remove();
});

it("onPages follows the member of an archive that is open, and goes back to none when it closes", async () => {
  const pages = writable({ unit: "page" as const, current: 4, total: 9 });
  const member = { controllers: writable({ pages }), status: writable({ phase: "ready" as const }), format: "pdf" };
  const archive = writable({ members: [], opening: null, refused: null, opened: null as unknown });
  const zip: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(host, c) {
        c.status({ phase: "ready" });
        return { controllers: { archive: { ...archive, open: async () => {}, back() {} } as never }, destroy: () => {} };
      },
    }),
  };
  const seen: (number | null)[] = [];
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[zip]}>
        <ViewerBody file={file("z")} chrome="none" onPages={(p) => void seen.push(p ? p.total : null)} />
      </ViewerProvider>,
    ),
  );
  expect(seen.at(-1)).toBeNull();
  await act(async () => archive.set({ ...archive.get(), opened: { member: { name: "a.pdf" }, file: file("m"), session: member } }));
  expect(seen.at(-1)).toBe(9);
  await act(async () => archive.set({ ...archive.get(), opened: null }));
  expect(seen.at(-1)).toBeNull();
  await act(async () => root.unmount());
  host.remove();
});

it("the focus follows the member of an archive a person opens, and comes back to its button", async () => {
  const member = (index: number) => ({ index, name: `${index}.pdf`, uncompressedSize: 1, encrypted: false });
  const nested = { controllers: writable({}), status: writable({ phase: "ready" as const }), format: "pdf" };
  const archive = writable({ members: [member(0), member(1)], opening: null as number | null, refused: null, opened: null as unknown });
  const shows = (index: number) => archive.set({ ...archive.get(), opening: null, opened: { member: member(index), file: file("m"), session: nested } });
  const zip: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(_, c) {
        c.status({ phase: "ready" });
        const open = async (index: number) => archive.set({ ...archive.get(), opening: index });
        return { controllers: { archive: { ...archive, open, back: () => archive.set({ ...archive.get(), opened: null }) } as never }, destroy: () => {} };
      },
    }),
  };
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <StrictMode>
        <ViewerProvider plugins={[zip]}>
          <ViewerBody file={file("z")} />
        </ViewerProvider>
      </StrictMode>,
    ),
  );
  const members = () => [...host.querySelectorAll<HTMLButtonElement>(".exav-viewer-member")];
  const back = () => host.querySelector<HTMLButtonElement>(".exav-viewer-archive-back button")!;
  members()[1]!.focus();
  await act(async () => members()[1]!.click());
  // A browser takes the focus off a button that is disabled.
  expect(members().map((b) => b.disabled)).toEqual([true, false]);
  await act(async () => shows(1));
  expect(document.activeElement).toBe(back());
  await act(async () => back().click());
  expect(document.activeElement).toBe(members()[1]);
  // Opened and closed by the host: the focus stays where the person has it.
  const field = document.createElement("input");
  document.body.append(field);
  field.focus();
  await act(async () => shows(0));
  expect(back()).not.toBeNull();
  await act(async () => archive.set({ ...archive.get(), opened: null }));
  expect(members()).toHaveLength(2);
  expect(document.activeElement).toBe(field);
  await act(async () => root.unmount());
  field.remove();
  host.remove();
});

it("a plugin's own label and error message replace the stock ones", async () => {
  const saying = (id: string, ...statuses: Status[]): FormatPlugin => ({
    ...plugin,
    load: async () => ({
      mount(host, c) {
        for (const s of statuses.slice(0, -1)) c.status(s);
        c.status(statuses.at(-1)!);
        return { controllers: {}, destroy: () => {} };
      },
    }),
  });
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  const said = async (p: FormatPlugin, id: string) => {
    await act(async () =>
      root.render(
        <ViewerProvider plugins={[p]}>
          <ViewerBody file={file(id)} />
        </ViewerProvider>,
      ),
    );
    return host.querySelector(".exav-viewer-status p")?.textContent;
  };
  expect(await said(saying("c", { phase: "converting", label: "Decoding the photo" }), "c")).toBe("Decoding the photo");
  expect(await said(saying("l", { phase: "loading", label: "Reading the HEIC" }), "l")).toBe("Reading the HEIC");
  expect(await said(saying("e", { phase: "error", error: { code: "file", message: "Not a HEIC file" } }), "e")).toBe("Not a HEIC file");
  // Without them, the stock messages.
  expect(await said(saying("s", { phase: "converting" }), "s")).toMatch(/\d+ ?%/);
  expect(await said(saying("f", { phase: "error", error: { code: "file" } }), "f")).not.toBe("Not a HEIC file");
  // A host's own code its table does not word shows the generic message, not the key.
  expect(await said(saying("h", { phase: "error", error: { code: "heic" } }), "h")).toBe("This file could not be shown.");
  // A step: its message, and a bar when it counts.
  expect(await said(saying("p", { phase: "converting", step: "convert", progress: 0.4 }), "p")).toBe("Converting the document…");
  expect(host.querySelector('[role="progressbar"]')?.getAttribute("aria-valuenow")).toBe("40");
  expect(await said(saying("q", { phase: "converting", step: "start" }), "q")).toBe("Starting the viewer…");
  expect(host.querySelector('[role="progressbar"]')).toBeNull();
  // A STEP is read as a model.
  expect(await said({ ...saying("r", { phase: "loading", step: "read" }), id: "step" }, "r")).toBe("Loading the model…");
  await act(async () => root.unmount());
  host.remove();
});

describe("the same file id with another source", () => {
  const events: string[] = [];
  const counting = (canReplace: boolean): FormatPlugin => ({
    ...plugin,
    load: async () => ({
      mount(host, c) {
        events.push("mount");
        host.textContent = c.file.id;
        c.status({ phase: "ready" });
        return {
          controllers: {},
          ...(canReplace && {
            replace: async (next) => void events.push(`replace ${(next.file.source as { url: string }).url}`),
          }),
          destroy: () => void events.push("destroy"),
        };
      },
    }),
  });
  const withSource = (url: string) => ({ id: "same", name: "same.fake", source: { url } });

  async function render(p: FormatPlugin, ...urls: string[]) {
    events.length = 0;
    const host = document.createElement("div");
    document.body.append(host);
    const root = createRoot(host);
    for (const url of urls) {
      await act(async () =>
        root.render(
          <ViewerProvider plugins={[p]}>
            <ViewerBody file={withSource(url)} />
          </ViewerProvider>,
        ),
      );
      await act(async () => {});
    }
    await act(async () => root.unmount());
    host.remove();
    return [...events];
  }

  it("replaces the document in place when the engine can", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(new Uint8Array([1]))));
    expect(await render(counting(true), "https://example.test/a", "https://example.test/b")).toEqual(["mount", "replace https://example.test/b", "destroy"]);
  });

  it("starts the session over when it cannot", async () => {
    expect(await render(counting(false), "https://example.test/a", "https://example.test/b")).toEqual(["mount", "destroy", "mount", "destroy"]);
  });

  it("does nothing for an address that is the same, though a new object each render", async () => {
    expect(await render(counting(true), "https://example.test/a", "https://example.test/a", "https://example.test/a")).toEqual(["mount", "destroy"]);
  });
});

describe("the zoom buttons and the drag toggle", () => {
  function controls() {
    const zoom = { ...writable({ scale: 2, min: 1, max: 4 }), setScale: vi.fn(), fit: vi.fn() };
    const state = writable({ mode: "pan" as "pan" | "select", available: true });
    const drag = { ...state, choose: vi.fn((mode: "pan" | "select") => state.set({ mode, available: state.get().available })) };
    const withControls: FormatPlugin = {
      ...plugin,
      load: async () => ({
        mount(host, c) {
          c.controllers({ zoom, drag });
          c.status({ phase: "ready" });
          return { controllers: { zoom, drag }, destroy: () => {} };
        },
      }),
    };
    return { zoom, state, drag, withControls };
  }
  async function show(p: FormatPlugin, components = {}) {
    const host = document.createElement("div");
    document.body.append(host);
    const root = createRoot(host);
    await act(async () =>
      root.render(
        <ViewerProvider plugins={[p]} components={components}>
          <ViewerBody file={file("t")} />
        </ViewerProvider>,
      ),
    );
    const button = (label: string) => host.querySelector<HTMLButtonElement>(`.exav-viewer-tools button[aria-label="${label}"]`);
    return { host, button, done: async () => (await act(async () => root.unmount()), host.remove()) };
  }

  it("zoom in and out by a step of a quarter, and fit; out at the least zoom and in at the most are disabled", async () => {
    const { zoom, withControls } = controls();
    const ui = await show(withControls);
    await act(async () => ui.button("Zoom in")!.click());
    expect(zoom.setScale).toHaveBeenLastCalledWith(2.5);
    await act(async () => ui.button("Zoom out")!.click());
    expect(zoom.setScale).toHaveBeenLastCalledWith(1.6);
    await act(async () => ui.button("Fit to the window")!.click());
    expect(zoom.fit).toHaveBeenCalledTimes(1);
    expect(ui.button("Zoom out")!.disabled).toBe(false);
    await act(async () => zoom.set({ scale: 1, min: 1, max: 4 }));
    expect(ui.button("Zoom out")!.disabled).toBe(true);
    await act(async () => zoom.set({ scale: 4, min: 1, max: 4 }));
    expect(ui.button("Zoom in")!.disabled).toBe(true);
    await ui.done();
  });

  it("the fit button is there once the view is not the fitted one, and not before", async () => {
    const { zoom, withControls } = controls();
    const ui = await show(withControls);
    expect(ui.button("Fit to the window")).not.toBeNull();
    // Leftmost: the buttons right of it do not move as it comes and goes.
    expect(ui.button("Fit to the window")!.nextElementSibling).toBe(ui.button("Zoom out"));
    await act(async () => zoom.set({ scale: 1.004, min: 0.25, max: 4 }));
    expect(ui.button("Fit to the window")).toBeNull();
    await act(async () => zoom.set({ scale: 0.5, min: 0.25, max: 4 }));
    expect(ui.button("Fit to the window")).not.toBeNull();
    await ui.done();
  });

  describe("the panel toggle", () => {
    const entries = [
      { title: "One", page: 1, depth: 0, offset: null },
      { title: "Two", page: 2, depth: 0, offset: null },
    ];
    beforeEach(() => Object.defineProperty(document, "fullscreenEnabled", { configurable: true, get: () => true }));
    afterEach(() => {
      vi.unstubAllGlobals();
      delete (document as unknown as Record<string, unknown>).fullscreenEnabled;
    });
    function withOutline(list: readonly (typeof entries)[number][]): FormatPlugin {
      const { zoom, drag } = controls();
      const outline = { ...writable(list), goTo: vi.fn() };
      return {
        ...plugin,
        load: async () => ({
          mount(host, c) {
            c.controllers({ zoom, drag, outline });
            c.status({ phase: "ready" });
            return { controllers: { zoom, drag, outline }, destroy: () => {} };
          },
        }),
      };
    }

    it("folds and unfolds the rail from the tools, beside the zoom buttons", async () => {
      vi.stubGlobal("innerWidth", 1400);
      const ui = await show(withOutline(entries));
      const rail = () => ui.host.querySelector(".exav-viewer-rail");
      expect(rail()).not.toBeNull();
      // After the zoom buttons.
      const toggle = ui.button("Hide the sections")!;
      expect(toggle.getAttribute("aria-expanded")).toBe("true");
      expect(toggle.closest(".exav-viewer-tool-group")!.previousElementSibling).toBe(ui.button("Zoom in")!.closest(".exav-viewer-tool-group"));
      // In one group with full screen, at the right end of it.
      expect([...toggle.parentElement!.children].map((b) => b.getAttribute("aria-label"))).toEqual(["Full screen", "Hide the sections"]);
      await act(async () => toggle.click());
      expect(rail()).toBeNull();
      expect(ui.button("Hide the sections")).toBeNull();
      await act(async () => ui.button("Sections")!.click());
      expect(rail()).not.toBeNull();
      expect(ui.button("Hide the sections")!.getAttribute("aria-expanded")).toBe("true");
      await ui.done();
    });

    it("starts folded on a narrow screen, and is not there when the rail has nothing to show", async () => {
      vi.stubGlobal("innerWidth", 800);
      const narrow = await show(withOutline(entries));
      expect(narrow.host.querySelector(".exav-viewer-rail")).toBeNull();
      expect(narrow.button("Sections")!.getAttribute("aria-expanded")).toBe("false");
      await narrow.done();
      const alone = await show(withOutline(entries.slice(0, 1)));
      expect(alone.button("Sections")).toBeNull();
      expect(alone.button("Hide the sections")).toBeNull();
      await alone.done();
    });

    it("a model's Part panel is open on a wide screen, as the rails of IFC and drawings are, and folded on a narrow one", async () => {
      const info = writable({ triangles: 12, sizeX: 1, sizeY: 2, sizeZ: 3 });
      const model: FormatPlugin = {
        ...plugin,
        load: async () => ({
          mount(host, c) {
            c.controllers({ info });
            c.status({ phase: "ready" });
            return { controllers: { info }, destroy: () => {} };
          },
        }),
      };
      vi.stubGlobal("innerWidth", 1400);
      const wide = await show(model);
      expect(wide.host.querySelector('nav[aria-label="Part"]')).not.toBeNull();
      expect(wide.button("Hide the panel")!.getAttribute("aria-expanded")).toBe("true");
      await wide.done();
      vi.stubGlobal("innerWidth", 800);
      const narrow = await show(model);
      expect(narrow.host.querySelector('nav[aria-label="Part"]')).toBeNull();
      expect(narrow.button("Part")!.getAttribute("aria-expanded")).toBe("false");
      await act(async () => narrow.button("Part")!.click());
      expect(narrow.host.querySelector('nav[aria-label="Part"]')).not.toBeNull();
      await narrow.done();
    });

    it("a rail of the host's own, given its info to usePanel, brings the default toggle and follows the fold", async () => {
      vi.stubGlobal("innerWidth", 1400);
      const Mine = () => {
        const { open } = usePanel({ title: "Mine", hideLabel: "Hide mine", icon: <i />, controls: "mine" });
        return open ? <aside id="mine">mine</aside> : null;
      };
      const ui = await show(withOutline(entries), { OutlineRail: () => <Mine /> });
      expect(ui.host.querySelector("#mine")).not.toBeNull();
      await act(async () => ui.button("Hide mine")!.click());
      expect(ui.host.querySelector("#mine")).toBeNull();
      await act(async () => ui.button("Mine")!.click());
      expect(ui.host.querySelector("#mine")).not.toBeNull();
      await ui.done();
    });

    it("a toggle of the host's own reads and sets the state with usePanel", async () => {
      vi.stubGlobal("innerWidth", 1400);
      const Toggle = () => {
        const { open, setOpen } = usePanel();
        return (
          <button id="mine" onClick={() => setOpen(!open)}>
            {String(open)}
          </button>
        );
      };
      const ui = await show(withOutline(entries), { PanelToggle: Toggle });
      const mine = () => ui.host.querySelector<HTMLButtonElement>("#mine")!;
      expect(mine().textContent).toBe("true");
      await act(async () => mine().click());
      expect(mine().textContent).toBe("false");
      expect(ui.host.querySelector(".exav-viewer-rail")).toBeNull();
      await ui.done();
    });

    it("is always open outside a viewer", async () => {
      let state!: ReturnType<typeof usePanel>;
      const Probe = () => ((state = usePanel()), null);
      const host = document.createElement("div");
      const root = createRoot(host);
      await act(async () => root.render(<Probe />));
      expect(state.open).toBe(true);
      expect(() => state.setOpen(false)).not.toThrow();
      await act(async () => root.unmount());
    });
  });

  describe("full screen", () => {
    function support(enabled: boolean) {
      const requestFullscreen = vi.fn(async () => {});
      const exitFullscreen = vi.fn(async () => {});
      let element: Element | null = null;
      Object.defineProperties(document, {
        fullscreenEnabled: { configurable: true, get: () => enabled },
        fullscreenElement: { configurable: true, get: () => element },
        exitFullscreen: { configurable: true, value: exitFullscreen },
      });
      HTMLElement.prototype.requestFullscreen = requestFullscreen;
      return {
        requestFullscreen,
        exitFullscreen,
        enter: (el: Element | null) => {
          element = el;
          document.dispatchEvent(new Event("fullscreenchange"));
        },
      };
    }
    afterEach(() => {
      for (const k of ["fullscreenEnabled", "fullscreenElement", "exitFullscreen"]) delete (document as unknown as Record<string, unknown>)[k];
      delete (HTMLElement.prototype as { requestFullscreen?: unknown }).requestFullscreen;
    });

    it("puts the viewer's box in full screen, and leaves it", async () => {
      const full = support(true);
      const { withControls } = controls();
      const ui = await show(withControls);
      await act(async () => ui.button("Full screen")!.click());
      expect(full.requestFullscreen).toHaveBeenCalledTimes(1);
      expect(full.requestFullscreen.mock.contexts[0]).toBe(ui.host.querySelector(".exav-viewer-body"));
      await act(async () => full.enter(ui.host.querySelector(".exav-viewer-body")));
      expect(ui.button("Full screen")).toBeNull();
      await act(async () => ui.button("Leave full screen")!.click());
      expect(full.exitFullscreen).toHaveBeenCalledTimes(1);
      await act(async () => full.enter(null));
      expect(ui.button("Full screen")).not.toBeNull();
      await ui.done();
    });

    it("useFullscreen serves a box of the host's own", async () => {
      const full = support(true);
      let api!: ReturnType<typeof useFullscreen>;
      const Box = () => {
        const ref = useRef<HTMLDivElement>(null);
        api = useFullscreen(() => ref.current);
        return <div ref={ref} id="box" />;
      };
      const host = document.createElement("div");
      document.body.append(host);
      const root = createRoot(host);
      await act(async () => root.render(<Box />));
      const box = host.querySelector("#box");
      expect(api.supported).toBe(true);
      expect(api.active).toBe(false);
      await act(async () => api.toggle());
      expect(full.requestFullscreen.mock.contexts[0]).toBe(box);
      await act(async () => full.enter(box));
      expect(api.active).toBe(true);
      // Another element in full screen is not this one.
      await act(async () => full.enter(host));
      expect(api.active).toBe(false);
      await act(async () => full.enter(box));
      await act(async () => api.toggle());
      expect(full.exitFullscreen).toHaveBeenCalledTimes(1);
      await act(async () => root.unmount());
      host.remove();
    });

    it("is not offered where the browser has no full screen", async () => {
      support(false);
      const { withControls } = controls();
      const ui = await show(withControls);
      expect(ui.button("Full screen")).toBeNull();
      expect(ui.button("Zoom in")).not.toBeNull();
      await ui.done();
    });
  });

  it("the toggle shows the mode, switches it, and is not there when there is no choice", async () => {
    const { state, drag, withControls } = controls();
    const ui = await show(withControls);
    expect(ui.button("Move the page")!.getAttribute("aria-pressed")).toBe("true");
    expect(ui.button("Select text")!.getAttribute("aria-pressed")).toBe("false");
    await act(async () => ui.button("Select text")!.click());
    expect(drag.choose).toHaveBeenLastCalledWith("select");
    expect(ui.button("Select text")!.getAttribute("aria-pressed")).toBe("true");
    await act(async () => state.set({ mode: "select", available: false }));
    expect(ui.button("Move the page")).toBeNull();
    expect(ui.button("Zoom in")).not.toBeNull();
    await ui.done();
  });

  it("each piece can be replaced, or dropped, by the host", async () => {
    const { withControls } = controls();
    const ui = await show(withControls, { ZoomControls: () => null, DragToggle: () => <b id="mine">mine</b> });
    expect(ui.button("Zoom in")).toBeNull();
    expect(ui.host.querySelector(".exav-viewer-tools #mine")).not.toBeNull();
    await ui.done();
  });
});

it("a provider given a viewer uses it as it is, whatever plugins it is also given", async () => {
  const mine = createViewer({ plugins: [plugin] });
  const mount = vi.spyOn(mine, "mount");
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider viewer={mine} plugins={[]}>
        <ViewerBody file={file("v")} />
      </ViewerProvider>,
    ),
  );
  expect(mount).toHaveBeenCalledTimes(1);
  expect(host.querySelector(".exav-viewer-body")?.getAttribute("data-phase")).toBe("ready");
  await act(async () => root.unmount());
  host.remove();
});

it("the warnings can be dismissed, and come back when they change", async () => {
  const warnings = writable([{ key: "proxy_without_graphics", count: 3 }]);
  const plugin2: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(host, c) {
        c.controllers({ warnings });
        c.status({ phase: "ready" });
        return { controllers: { warnings }, destroy: () => {} };
      },
    }),
  };
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[plugin2]}>
        <ViewerBody file={file("w")} />
      </ViewerProvider>,
    ),
  );
  const box = () => host.querySelector(".exav-viewer-warnings");
  expect(box()?.textContent).toMatch(/3/);
  await act(async () => host.querySelector<HTMLButtonElement>(".exav-viewer-warnings button")!.click());
  expect(box()).toBeNull();
  await act(async () => warnings.set([{ key: "proxy_without_graphics", count: 4 }]));
  expect(box()?.textContent).toMatch(/4/);
  await act(async () => root.unmount());
  host.remove();
});

it("a warning lists the names it carries after its message", async () => {
  const warnings = writable<Warning[]>([{ key: "external_references", count: 2, names: ["walls.dwg", "photo.png"] }]);
  const plugin2: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(host, c) {
        c.controllers({ warnings });
        c.status({ phase: "ready" });
        return { controllers: { warnings }, destroy: () => {} };
      },
    }),
  };
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[plugin2]}>
        <ViewerBody file={file("w")} />
      </ViewerProvider>,
    ),
  );
  const p = host.querySelector(".exav-viewer-warnings p");
  expect(p?.textContent).toBe("2 external references are not drawn. walls.dwg, photo.png");
  expect(p?.querySelector(".exav-viewer-warning-names")?.textContent).toBe(" walls.dwg, photo.png");
  await act(async () => root.unmount());
  host.remove();
});

it("the outline rail shows from two entries, not for one", async () => {
  const entry = (title: string) => ({ title, page: 1, depth: 0, offset: null });
  const outlined = (entries: ReturnType<typeof entry>[]): FormatPlugin => ({
    ...plugin,
    load: async () => ({
      mount(host, c) {
        const outline = { ...writable(entries), goTo() {} };
        c.controllers({ outline });
        c.status({ phase: "ready" });
        return { controllers: { outline }, destroy: () => {} };
      },
    }),
  });
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  const shown = async (entries: ReturnType<typeof entry>[]) => {
    await act(async () =>
      root.render(
        <ViewerProvider plugins={[outlined(entries)]}>
          <ViewerBody file={file(`o${entries.length}`)} />
        </ViewerProvider>,
      ),
    );
    return host.querySelectorAll(".exav-viewer-outline-entry").length;
  };
  expect(await shown([entry("Only")])).toBe(0);
  expect(await shown([entry("One"), entry("Two")])).toBe(2);
  await act(async () => root.unmount());
  host.remove();
});

it("a workbook's sheets are tabs below it, from two sheets, the current one selected, and its cell is above", async () => {
  const selected: number[] = [];
  const state = writable<ReturnType<SheetsController["get"]>>({ items: [{ index: 0, name: "Quote" }], current: 0 });
  const sheets = { ...state, select: async (i: number) => void selected.push(i) };
  const book: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(host, c) {
        c.status({ phase: "ready" });
        return { controllers: { sheets }, destroy: () => {} };
      },
    }),
  };
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () => {
    root.render(
      <ViewerProvider plugins={[book]} locale="de">
        <ViewerBody file={file("book")} />
      </ViewerProvider>,
    );
    await loadLanguage("de");
  });
  expect(host.querySelector(".exav-viewer-sheet-tabs")).toBeNull();
  const bar = () => host.querySelector(".exav-viewer-cell-bar");
  // There from the start, so that the sheet does not move.
  expect(bar()!.textContent).toBe("");
  const hold = (cell: object) => act(async () => state.set({ ...state.get(), selected: { range: "B2", text: "a\nb\u202ec", copies: true, ...cell } }));
  await hold({});
  expect(bar()!.getAttribute("aria-label")).toBe("Ausgewählte Zelle");
  expect([...bar()!.children].map((c) => c.textContent)).toEqual(["B2", "a\nb\u{fffd}c"]);
  await hold({ formula: "SUM(A1:A2)", copies: false });
  expect([...bar()!.children].map((c) => c.textContent)).toEqual(["B2", "=SUM(A1:A2)", "Zu viele Zellen, um sie auf einmal zu kopieren"]);
  await act(async () => state.set({ items: [{ index: 0, name: "Quote" }, { index: 1, name: "Notes" }], current: 0 }));
  const tabs = [...host.querySelectorAll<HTMLButtonElement>(".exav-viewer-sheet-tab")];
  expect(tabs.map((t) => [t.textContent, t.getAttribute("aria-selected")])).toEqual([
    ["Quote", "true"],
    ["Notes", "false"],
  ]);
  expect(host.querySelector(".exav-viewer-sheet-tabs")!.getAttribute("aria-label")).toBe("Tabellenblätter");
  await act(async () => state.set({ items: [{ index: 0, name: "Quote" }, { index: 1, name: "Notes", hidden: true, color: "#ff0000" }], current: 0 }));
  expect(tabs[1]!.textContent).toBe("Notes (ausgeblendet)");
  expect(tabs[1]!.style.boxShadow).toContain("#ff0000");
  expect(tabs[0]!.style.boxShadow).toBe("");
  // Below the surface, in the stage's flow: not over the sheet.
  expect(host.querySelector(".exav-viewer-stage > .exav-viewer-sheet-tabs")).not.toBeNull();
  await act(async () => tabs[1]!.click());
  expect(selected).toEqual([1]);
  await act(async () => root.unmount());
  host.remove();
});

it("keeps a password being typed when the host renders again with an inline translate", async () => {
  const locked: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(_host, c) {
        c.status({ phase: "password", reply: () => {} });
        return { controllers: {}, destroy: () => {} };
      },
    }),
  };
  const plugins = [locked];
  const shown = file("a");
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  const render = (open: string) =>
    act(async () =>
      root.render(
        <ViewerProvider plugins={plugins} translate={(key) => (key === "password_open" ? open : key)}>
          <ViewerBody file={shown} />
        </ViewerProvider>,
      ),
    );
  await render("Open");
  const input = host.querySelector<HTMLInputElement>("input[type=password]")!;
  input.value = "lant";
  await render("Ouvrir");
  expect(host.querySelector("input[type=password]")).toBe(input);
  expect(input.value).toBe("lant");
  expect(host.querySelector(".exav-viewer-password button")!.textContent).toBe("Ouvrir");
  await act(async () => root.unmount());
  host.remove();
});

// A host's own buttons need the session's controllers (zoom, say), which
// `onStatus` and `onPages` do not give.
it("children are drawn in the stage, and a function of them gets the session's state", async () => {
  const pages = writable({ unit: "page" as const, current: 1, total: 3 });
  const withPages: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(host, c) {
        host.textContent = c.file.id;
        c.controllers({ pages });
        c.status({ phase: "ready" });
        return { controllers: { pages }, destroy: () => {} };
      },
    }),
  };
  const seen: { phase: string; total: number | undefined; session: boolean }[] = [];
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[withPages]}>
        <ViewerBody file={file("a")}>
          {({ session, status, controllers }) => {
            seen.push({ phase: status.phase, total: controllers.pages?.get()?.total, session: !!session });
            return <button id="mine">mine</button>;
          }}
        </ViewerBody>
        <ViewerBody file={file("b")}>
          <i id="plain">plain</i>
        </ViewerBody>
      </ViewerProvider>,
    ),
  );
  expect(host.querySelector(".exav-viewer-stage #mine")).not.toBeNull();
  expect(host.querySelector(".exav-viewer-stage #plain")).not.toBeNull();
  expect(seen.at(-1)).toEqual({ phase: "ready", total: 3, session: true });
  await act(async () => root.unmount());
  host.remove();
});

it("comments the document says it has are listed by a button of their own, and followed only then", async () => {
  const state = writable<CommentsState>({ items: [], open: null, reading: false, capped: false });
  let following = 0;
  const comments = {
    get: state.get,
    subscribe(on: (s: CommentsState) => void) {
      following++;
      const stop = state.subscribe(on);
      return () => {
        following--;
        stop();
      };
    },
    open() {},
    read() {},
  };
  const outline = { ...writable([1, 2].map((page) => ({ title: `S${page}`, page, depth: 0, offset: null }))), goTo() {} };
  const mounted = async (known: boolean) => {
    const controllers = { outline, comments: known ? { ...comments, known: true as const } : comments };
    const commented: FormatPlugin = {
      ...plugin,
      load: async () => ({
        mount(_host, c) {
          c.controllers(controllers);
          c.status({ phase: "ready" });
          return { controllers, destroy: () => {} };
        },
      }),
    };
    const host = document.createElement("div");
    document.body.append(host);
    const root = createRoot(host);
    await act(async () =>
      root.render(
        <ViewerProvider plugins={[commented]}>
          <ViewerBody file={file("n")} />
        </ViewerProvider>,
      ),
    );
    const end = async () => {
      await act(async () => root.unmount());
      host.remove();
    };
    return { host, end };
  };
  const button = (host: HTMLElement) => host.querySelector<HTMLButtonElement>('.exav-viewer-tools button[aria-label="Show comments"]');
  state.set({ items: [{ id: "1.0", page: 1, type: "Comment", author: "Ada", date: "", text: "why", resolved: true, area: null, replies: [] }], open: null, reading: false, capped: false });

  // A PDF's are in the panel, without a button.
  const pdf = await mounted(false);
  expect(button(pdf.host)).toBeNull();
  expect(pdf.host.querySelector(".exav-viewer-comments")).not.toBeNull();
  await pdf.end();

  const { host, end } = await mounted(true);
  expect(button(host)!.getAttribute("aria-pressed")).toBe("false");
  expect(host.querySelector(".exav-viewer-comments")).toBeNull();
  expect(following).toBe(0);
  // Also with the panel folded.
  await act(async () => host.querySelector<HTMLButtonElement>(".exav-viewer-tools button[aria-expanded]")!.click());
  expect(host.querySelector(".exav-viewer-rail")).toBeNull();
  await act(async () => button(host)!.click());
  expect(button(host)!.getAttribute("aria-pressed")).toBe("true");
  const entry = host.querySelector<HTMLElement>(".exav-viewer-comments .exav-viewer-comment-entry")!;
  expect(host.querySelector(".exav-viewer-comments-title")!.textContent).toBe("Comments");
  expect(entry.textContent).toBe("Ada why Resolved");
  expect(entry.dataset.resolved).toBe("true");
  expect(following).toBeGreaterThan(0);
  await act(async () => button(host)!.click());
  expect(host.querySelector(".exav-viewer-rail")).toBeNull();
  expect(following).toBe(0);
  await end();
});

it("a list of comments that waits to be asked for has a button, and says when there are none", async () => {
  const state = writable<CommentsState>({ items: [], open: null, reading: false, capped: false, ask: true });
  let asked = 0;
  const comments = { ...state, open() {}, read: () => void asked++ };
  const outline = { ...writable([1, 2].map((page) => ({ title: `S${page}`, page, depth: 0, offset: null }))), goTo() {} };
  const commented: FormatPlugin = {
    ...plugin,
    load: async () => ({
      mount(_host, c) {
        c.controllers({ outline, comments });
        c.status({ phase: "ready" });
        return { controllers: { outline, comments }, destroy: () => {} };
      },
    }),
  };
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[commented]}>
        <ViewerBody file={file("n")} />
      </ViewerProvider>,
    ),
  );
  const list = () => host.querySelector(".exav-viewer-comments");
  const button = list()!.querySelector("button")!;
  expect(button.textContent).toBe("Show comments");
  await act(async () => button.click());
  expect(asked).toBe(1);
  await act(async () => state.set({ items: [], open: null, reading: true, capped: false, asked: true }));
  expect(list()?.textContent).toBe("Reading the comments…");
  await act(async () => state.set({ items: [], open: null, reading: false, capped: false, asked: true }));
  expect(list()?.textContent).toBe("This document has no comments.");
  // A file held whole with no comments shows nothing, as before.
  await act(async () => state.set({ items: [], open: null, reading: false, capped: false }));
  expect(list()).toBeNull();
  await act(async () => root.unmount());
  host.remove();
});
