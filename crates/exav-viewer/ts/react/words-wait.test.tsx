// The UI is unseen until the words of its language are there, and its file loads meanwhile.
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const files = vi.hoisted(() => ({ it: null as null | Promise<{ default: Record<string, string> }> }));
vi.mock("../core/locales.js", () => ({ LOCALE_FILES: { it: () => files.it, pl: () => files.it, hu: () => files.it } }));

import { addLanguage } from "../core/messages.js";
import type { FormatPlugin } from "../core/types.js";
import { ViewerProvider } from "./context.js";
import { ViewerBody } from "./ViewerBody.js";
import { ViewerDialog } from "./ViewerDialog.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const mounted = vi.fn();
const plugin: FormatPlugin = {
  id: "fake",
  match: { extensions: [".fake"] },
  capabilities: [],
  options: {},
  load: async () => ({
    mount(_, c) {
      mounted();
      c.status({ phase: "ready" });
      return { controllers: {}, destroy: () => {} };
    },
  }),
};
const FILE = { id: "a", name: "a.fake", source: { bytes: new Uint8Array([1]) } };

let host: HTMLElement;
let root: ReturnType<typeof createRoot>;
beforeEach(() => {
  mounted.mockClear();
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  host = document.body.appendChild(document.createElement("div"));
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const open = (locale: string) =>
  act(async () =>
    root.render(
      <ViewerProvider plugins={[plugin]} locale={locale}>
        <ViewerBody file={FILE} />
      </ViewerProvider>,
    ),
  );
const waiting = () => host.querySelector(".exav-viewer-body")!.hasAttribute("data-waiting");

it("waits for the words while the file loads", async () => {
  let arrive!: (file: { default: Record<string, string> }) => void;
  files.it = new Promise((resolve) => (arrive = resolve));
  await open("it");
  await act(async () => void (await vi.advanceTimersByTimeAsync(100)));
  expect(waiting()).toBe(true);
  expect(mounted).toHaveBeenCalledOnce();
  await act(async () => arrive({ default: { close: "Chiudi" } }));
  expect(waiting()).toBe(false);
  expect(mounted).toHaveBeenCalledOnce();
});

it("is shown in English after three seconds, or once the words cannot be fetched", async () => {
  files.it = new Promise(() => {});
  await open("pl");
  await act(async () => void (await vi.advanceTimersByTimeAsync(2900)));
  expect(waiting()).toBe(true);
  await act(async () => void (await vi.advanceTimersByTimeAsync(200)));
  expect(waiting()).toBe(false);

  vi.spyOn(console, "warn").mockImplementation(() => {});
  files.it = Promise.reject(new Error("offline"));
  await open("hu");
  expect(waiting()).toBe(false);
});

it("the dialog, with its buttons, waits too", async () => {
  HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
    this.open = true;
  };
  HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) {
    this.open = false;
  };
  let arrive!: (file: { default: Record<string, string> }) => void;
  files.it = new Promise((resolve) => (arrive = resolve));
  await act(async () =>
    root.render(
      <ViewerProvider plugins={[plugin]} locale="hu">
        <ViewerDialog items={[{ ...FILE, title: "a.fake" }]} index={0} onIndexChange={() => {}} />
      </ViewerProvider>,
    ),
  );
  const inner = () => document.querySelector(".exav-viewer-dialog-inner")!;
  expect(inner().hasAttribute("data-waiting")).toBe(true);
  await act(async () => arrive({ default: { close: "Bezárás" } }));
  expect(inner().hasAttribute("data-waiting")).toBe(false);
});

it("waits for nothing in English, or in a language the app bundles", async () => {
  addLanguage("da", { close: "Luk" });
  for (const locale of ["en", "da"]) {
    await open(locale);
    expect(waiting(), locale).toBe(false);
  }
});
