import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it } from "vitest";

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
  await act(async () => root.render(<Stack locale="fr" />));
  const close = document.querySelector<HTMLButtonElement>('button[aria-label="Fermer"]');
  expect(close).not.toBeNull();
  await act(async () => close!.click());
  expect(changes).toEqual([null]);
});
