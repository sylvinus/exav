import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";

import { writable } from "../core/store.js";
import type { FindController, FindState } from "../core/types.js";
import { ViewerProvider } from "./context.js";
import { Piece } from "./parts.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const hosts: HTMLElement[] = [];
afterEach(() => {
  for (const h of hosts.splice(0)) h.remove();
});

/** A controller that records what it is asked. */
function controller(state: FindState = { query: "", count: 0, current: -1, capped: false }) {
  const store = writable(state);
  const calls: string[] = [];
  const find: FindController = {
    ...store,
    setQuery: (q) => void calls.push(`query:${q}`),
    next: () => void calls.push("next"),
    prev: () => void calls.push("prev"),
  };
  return { find, store, calls };
}

async function render(find: FindController, locale = "en"): Promise<HTMLElement> {
  const host = document.createElement("div");
  document.body.append(host);
  hosts.push(host);
  await act(async () =>
    createRoot(host).render(
      <ViewerProvider plugins={[]} locale={locale}>
        <Piece name="DrawingRail" props={{ find }} />
      </ViewerProvider>,
    ),
  );
  return host;
}

const type = async (input: HTMLInputElement, value: string) =>
  act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
const press = async (input: HTMLInputElement, key: string, shiftKey = false) => act(async () => void input.dispatchEvent(new KeyboardEvent("keydown", { key, shiftKey, bubbles: true, cancelable: true })));

describe("the drawing's find box", () => {
  it("looks for what is typed, goes to the next hit on Enter and to the previous on Shift and Enter", async () => {
    const { find, calls } = controller();
    const host = await render(find);
    const input = host.querySelector<HTMLInputElement>("input[type=search]")!;
    expect(input.getAttribute("aria-label")).toBe("Find in the drawing");
    await type(input, "door");
    await press(input, "Enter");
    await press(input, "Enter", true);
    expect(calls).toEqual(["query:door", "next", "prev"]);
  });

  it("clears on Escape without letting a dialog around it close, and leaves an empty box to the dialog", async () => {
    const { find, calls } = controller();
    const host = await render(find);
    const input = host.querySelector<HTMLInputElement>("input[type=search]")!;
    await type(input, "door");
    const escape = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    await act(async () => void input.dispatchEvent(escape));
    expect(escape.defaultPrevented).toBe(true);
    expect(input.value).toBe("");
    expect(calls).toEqual(["query:door", "query:"]);
    const again = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    await act(async () => void input.dispatchEvent(again));
    expect(again.defaultPrevented).toBe(false);
  });

  it("says where the view is among the hits, and when there are none", async () => {
    const { find, store } = controller({ query: "door", count: 12, current: 2, capped: false });
    const host = await render(find);
    const status = () => host.querySelector(".exav-viewer-find-status")?.textContent;
    expect(status()).toBe("3 of 12");
    await act(async () => store.set({ query: "door", count: 10000, current: 0, capped: true }));
    expect(status()).toBe("1 of more than 10,000");
    await act(async () => store.set({ query: "windows", count: 0, current: -1, capped: false }));
    expect(status()).toBe("No match");
    await act(async () => store.set({ query: "", count: 0, current: -1, capped: false }));
    expect(status()).toBe("");
  });

  it("has its buttons go round the hits, when there is more than one", async () => {
    const { find, store, calls } = controller({ query: "d", count: 1, current: 0, capped: false });
    const host = await render(find);
    const [prev, next] = [...host.querySelectorAll<HTMLButtonElement>(".exav-viewer-find button")] as [HTMLButtonElement, HTMLButtonElement];
    expect([prev.disabled, next.disabled]).toEqual([true, true]);
    await act(async () => store.set({ query: "d", count: 2, current: 0, capped: false }));
    expect([prev.disabled, next.disabled]).toEqual([false, false]);
    await act(async () => void next.click());
    await act(async () => void prev.click());
    expect(calls).toEqual(["next", "prev"]);
    expect([prev.getAttribute("aria-label"), next.getAttribute("aria-label")]).toEqual(["Previous match", "Next match"]);
  });

  it("speaks the provider's language", async () => {
    const { find } = controller({ query: "porte", count: 4, current: 0, capped: false });
    const host = await render(find, "fr");
    // The words of a language are a file of their own.
    await vi.waitFor(async () => {
      await act(async () => {});
      expect(host.querySelector(".exav-viewer-find-status")?.textContent).toBe("1 sur 4");
    });
    expect(host.querySelector("input")?.getAttribute("aria-label")).toBe("Rechercher dans le dessin");
  });
});
