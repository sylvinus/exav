import { act, StrictMode, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it } from "vitest";

import { loadLanguage } from "../core/messages.js";
import { writable } from "../core/store.js";
import type { FormatPlugin } from "../core/types.js";
import { ViewerProvider } from "./context.js";
import { ViewerDialog, type ViewerDialogItem } from "./ViewerDialog.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
// jsdom has neither.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
  this.open = true;
};
HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) {
  this.open = false;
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

const items: ViewerDialogItem[] = ["a", "b", "c"].map((id) => ({
  id,
  name: `${id}.fake`,
  title: id.toUpperCase(),
  hint: "FAKE",
  source: { bytes: new Uint8Array([1]) },
}));

let host: HTMLDivElement;
let root: Root;
let changes: (number | null)[];
beforeEach(() => {
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
  changes = [];
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
});

function Stack({ locale, arrows }: { locale: string; arrows?: "canvas" | "dialog" }) {
  const [index, setIndex] = useState<number | null>(0);
  return (
    <ViewerProvider plugins={[plugin]} locale={locale}>
      <ViewerDialog
        items={items}
        arrows={arrows}
        index={index}
        onIndexChange={(i) => {
          changes.push(i);
          setIndex(i);
        }}
      />
    </ViewerProvider>
  );
}

const title = () => document.querySelector(".exav-viewer-dialog-title")?.textContent;
const counter = () => document.querySelector(".exav-viewer-counter")?.textContent;
const key = (k: string) => act(async () => void window.dispatchEvent(new KeyboardEvent("keydown", { key: k })));

it("walks the stack with the arrow keys, round from the first to the last", async () => {
  await act(async () => root.render(<Stack locale="en" />));
  expect(document.querySelector<HTMLDialogElement>("dialog.exav-viewer-dialog")?.open).toBe(true);
  expect([title(), counter()]).toEqual(["AFAKE", "1 / 3"]);
  await key("ArrowRight");
  expect([title(), counter()]).toEqual(["BFAKE", "2 / 3"]);
  await key("ArrowLeft");
  await key("ArrowLeft");
  expect([title(), counter()]).toEqual(["CFAKE", "3 / 3"]);
  expect(changes).toEqual([1, 0, 2]);
});

it("leaves an arrow key to the canvas that took it", async () => {
  await act(async () => root.render(<Stack locale="en" />));
  await act(async () => void window.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", cancelable: true })));
  expect(changes).toEqual([1]);
  // A canvas that moved its view stopped the key before it reached the window.
  const taken = new KeyboardEvent("keydown", { key: "ArrowRight", cancelable: true });
  taken.preventDefault();
  await act(async () => void window.dispatchEvent(taken));
  expect(changes).toEqual([1]);
});

/** A canvas in the dialog that takes every arrow as the viewer's canvases do, and says which it got. */
function canvasIn(dialog: Element): { canvas: HTMLCanvasElement; got: string[] } {
  const canvas = document.createElement("canvas");
  canvas.tabIndex = 0;
  const got: string[] = [];
  canvas.addEventListener("keydown", (e) => {
    got.push((e.shiftKey ? "Shift+" : "") + e.key);
    e.preventDefault();
  });
  dialog.append(canvas);
  return { canvas, got };
}

const press = (target: EventTarget, k: string, init: KeyboardEventInit = {}) =>
  act(async () => void target.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true, ...init })));

it("leaves Left and Right to a focused canvas by default", async () => {
  await act(async () => root.render(<Stack locale="en" />));
  const { canvas, got } = canvasIn(document.querySelector("dialog.exav-viewer-dialog")!);
  await press(canvas, "ArrowRight");
  await press(canvas, "ArrowLeft");
  await press(canvas, "ArrowUp");
  expect(got).toEqual(["ArrowRight", "ArrowLeft", "ArrowUp"]);
  expect(changes).toEqual([]);
});

it("arrows dialog: takes Left and Right before the canvas, which keeps the rest", async () => {
  await act(async () => root.render(<Stack locale="en" arrows="dialog" />));
  const { canvas, got } = canvasIn(document.querySelector("dialog.exav-viewer-dialog")!);
  await press(canvas, "ArrowRight");
  await press(canvas, "ArrowLeft");
  await press(canvas, "ArrowLeft");
  expect(changes).toEqual([1, 0, 2]);
  expect(got).toEqual([]);
  await press(canvas, "ArrowUp");
  await press(canvas, "ArrowDown");
  await press(canvas, "ArrowRight", { shiftKey: true });
  await press(canvas, "+");
  expect(got).toEqual(["ArrowUp", "ArrowDown", "Shift+ArrowRight", "+"]);
  expect(changes).toEqual([1, 0, 2]);
});

it("arrows dialog: one key press goes one file on, and a text box keeps its caret", async () => {
  await act(async () => root.render(<Stack locale="en" arrows="dialog" />));
  // On the window itself the capturing and the bubbling listener both run.
  await press(window, "ArrowRight");
  expect(changes).toEqual([1]);
  const box = document.createElement("input");
  box.type = "search";
  document.querySelector("dialog.exav-viewer-dialog")!.append(box);
  await press(box, "ArrowRight");
  expect(changes).toEqual([1]);
});

it("arrows dialog: a key with the browser's modifier is not taken", async () => {
  await act(async () => root.render(<Stack locale="en" arrows="dialog" />));
  const { canvas, got } = canvasIn(document.querySelector("dialog.exav-viewer-dialog")!);
  await press(canvas, "ArrowLeft", { altKey: true });
  expect(got).toEqual(["ArrowLeft"]);
  expect(changes).toEqual([]);
});

it("leaves an arrow to a page wider than the view, until its edge", async () => {
  await act(async () => root.render(<Stack locale="en" />));
  const page = document.createElement("div");
  page.style.overflowX = "auto";
  Object.defineProperties(page, { clientWidth: { value: 100 }, scrollWidth: { value: 300 } });
  document.querySelector("dialog.exav-viewer-dialog")!.append(page);
  await press(page, "ArrowRight");
  expect(changes).toEqual([]);
  page.scrollLeft = 200;
  await press(page, "ArrowRight");
  expect(changes).toEqual([1]);
});

it.each(["shiftKey", "altKey", "ctrlKey", "metaKey"])("leaves an arrow with %s to the browser", async (modifier) => {
  await act(async () => root.render(<Stack locale="en" />));
  await press(window, "ArrowRight", { [modifier]: true });
  await press(window, "ArrowLeft", { [modifier]: true });
  expect(changes).toEqual([]);
});

it("leaves the arrow keys to a text box, where they move the caret", async () => {
  await act(async () => root.render(<Stack locale="en" />));
  const box = document.createElement("input");
  box.type = "search";
  document.querySelector("dialog.exav-viewer-dialog")!.append(box);
  await act(async () => void box.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true })));
  expect(changes).toEqual([]);
  // A checkbox does not use them.
  const check = document.createElement("input");
  check.type = "checkbox";
  document.querySelector("dialog.exav-viewer-dialog")!.append(check);
  await act(async () => void check.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true })));
  expect(changes).toEqual([1]);
});

it("closes on Escape, which the browser sends to the dialog as cancel", async () => {
  await act(async () => root.render(<Stack locale="en" />));
  const dialog = document.querySelector("dialog.exav-viewer-dialog")!;
  await act(async () => void dialog.dispatchEvent(new Event("cancel", { cancelable: true })));
  expect(changes).toEqual([null]);
  expect(document.querySelector("dialog.exav-viewer-dialog")).toBeNull();
});

it("closes the dialog before it leaves the page, which is what gives the focus back, and opens it once under StrictMode", async () => {
  const calls: string[] = [];
  const { showModal, close } = HTMLDialogElement.prototype;
  HTMLDialogElement.prototype.showModal = function () {
    calls.push(`show ${this.isConnected}`);
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    calls.push(`close ${this.isConnected}`);
    this.open = false;
  };
  try {
    await act(async () => root.render(<StrictMode><Stack locale="en" /></StrictMode>));
    expect(calls.at(-1)).toBe("show true");
    expect(document.querySelector<HTMLDialogElement>("dialog.exav-viewer-dialog")!.open).toBe(true);
    calls.length = 0;
    await key("ArrowRight");
    expect(calls).toEqual([]);
    await act(async () => document.querySelector<HTMLButtonElement>('button[aria-label="Close"]')!.click());
    expect(calls).toEqual(["close true"]);
  } finally {
    Object.assign(HTMLDialogElement.prototype, { showModal, close });
  }
});

it("closes on an Escape a sandboxed frame hands back, and on no other made-up one", async () => {
  await act(async () => root.render(<Stack locale="en" />));
  await key("Escape");
  expect(changes).toEqual([]);
  const frame = document.createElement("iframe");
  document.querySelector("dialog.exav-viewer-dialog")!.append(frame);
  await act(async () => void frame.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true })));
  expect(changes).toEqual([null]);
});

it("speaks the provider's language", async () => {
  await act(async () => {
    root.render(<Stack locale="fr" />);
    await loadLanguage("fr");
  });
  const close = document.querySelector<HTMLButtonElement>('button[aria-label="Fermer"]');
  expect(close).not.toBeNull();
  await act(async () => close!.click());
  expect(changes).toEqual([null]);
});

/** Stands for a drawing's or a model's plugin: a panel of figures. */
const modelPlugin: FormatPlugin = {
  ...plugin,
  id: "stl",
  match: { extensions: [".stl"] },
  load: async () => ({
    mount(_host, c) {
      const info = writable({ triangles: 12 });
      c.controllers({ info });
      c.status({ phase: "ready" });
      return { controllers: { info }, destroy: () => {} };
    },
  }),
};

/** Stands for the PDF plugin: a side panel of two sections, open on a wide screen. */
const pdfPlugin: FormatPlugin = {
  ...plugin,
  id: "pdf",
  match: { extensions: [".pdf"] },
  load: async () => ({
    mount(_host, c) {
      const outline = { ...writable([1, 2].map((page) => ({ title: `S${page}`, page, depth: 0, offset: null }))), goTo() {} };
      c.controllers({ outline });
      c.status({ phase: "ready" });
      return { controllers: { outline }, destroy: () => {} };
    },
  }),
};

const pdfs: ViewerDialogItem[] = ["a", "b", "c"].map((id) => ({ id, name: `${id}.pdf`, title: id.toUpperCase(), source: { bytes: new Uint8Array([1]) } }));

it("a PDF's side panel, folded by hand, stays folded for the next files until the dialog is closed", async () => {
  let go: (index: number | null) => void = () => {};
  function Pdfs() {
    const [index, setIndex] = useState<number | null>(0);
    go = setIndex;
    return (
      <ViewerProvider plugins={[pdfPlugin]}>
        <ViewerDialog items={pdfs} index={index} onIndexChange={setIndex} />
      </ViewerProvider>
    );
  }
  const toggle = () => document.querySelector<HTMLButtonElement>("button[aria-controls][aria-expanded]")!;
  const open = () => toggle().getAttribute("aria-expanded");
  await act(async () => root.render(<Pdfs />));
  expect(open()).toBe("true");
  await act(async () => toggle().click());
  await act(async () => go(1));
  expect(title()).toBe("B");
  expect(open()).toBe("false");
  // Opened again holds too.
  await act(async () => toggle().click());
  await act(async () => go(2));
  expect(open()).toBe("true");
  await act(async () => toggle().click());
  await act(async () => go(null));
  await act(async () => go(0));
  expect(open()).toBe("true");
});

it("a panel folded for a PDF stays folded for a model, and one opened for a model opens the PDF's", async () => {
  let go: (index: number | null) => void = () => {};
  const mixed: ViewerDialogItem[] = ["a.pdf", "b.stl"].map((name) => ({ id: name, name, title: name, source: { bytes: new Uint8Array([1]) } }));
  function Mixed() {
    const [index, setIndex] = useState<number | null>(0);
    go = setIndex;
    return (
      <ViewerProvider plugins={[pdfPlugin, modelPlugin]}>
        <ViewerDialog items={mixed} index={index} onIndexChange={setIndex} />
      </ViewerProvider>
    );
  }
  const toggle = () => document.querySelector<HTMLButtonElement>("button[aria-controls][aria-expanded]")!;
  const open = () => toggle().getAttribute("aria-expanded");
  await act(async () => root.render(<Mixed />));
  await act(async () => toggle().click());
  await act(async () => go(1));
  expect(open()).toBe("false");
  await act(async () => toggle().click());
  await act(async () => go(0));
  expect(open()).toBe("true");
});
