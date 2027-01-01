// @vitest-environment jsdom
// What `Viewer.prefetch` fetches for PDF with the default engine.
import { afterEach, describe, expect, it, vi } from "vitest";

import { FONT_FILES } from "../../cad/renderer/fonts.js";
import { pdf } from "../index.js";
import { STANDARD_FONTS } from "./standard-fonts.js";

/** Stands for the PDF worker, and says `message` once started. */
function workerSaying(message: object) {
  const started: { terminated: boolean }[] = [];
  vi.stubGlobal(
    "Worker",
    class {
      onmessage: ((event: MessageEvent) => void) | null = null;
      terminated = false;
      constructor() {
        started.push(this);
        queueMicrotask(() => this.onmessage?.({ data: message } as MessageEvent));
      }
      terminate() {
        this.terminated = true;
      }
    },
  );
  return started;
}

const names = (urls: readonly string[]) => urls.map((u) => u.slice(u.lastIndexOf("/") + 1)).sort();
const PACKAGED = [...FONT_FILES.map((f) => f.file), ...STANDARD_FONTS.keys(), "cmaps.brotli"].sort();

afterEach(() => vi.unstubAllGlobals());

describe("prefetch with the default engine", () => {
  it("starts the worker, stops it once its module is there, and names the fonts and the CMaps", async () => {
    const started = workerSaying({ type: "loaded" });
    const fetched = vi.fn();
    vi.stubGlobal("fetch", fetched);
    const urls = await pdf({ fonts: { url: ["/more/", "/cjk/"] } }).prefetch!("/assets/");
    expect(started.map((w) => w.terminated)).toEqual([true]);
    // Neither the font packages nor anything under `assetBase`.
    expect(names(urls)).toEqual(PACKAGED);
    expect(urls.filter((u) => /\/assets\/manifest|\/more\/|\/cjk\//.test(u))).toEqual([]);
    expect(fetched).not.toHaveBeenCalled();
  });

  it("names them where `latinUrl` serves them", async () => {
    workerSaying({ type: "loaded" });
    const urls = await pdf({ fonts: { latinUrl: "https://fonts.test/latin" } }).prefetch!("/assets/");
    expect(names(urls)).toEqual(PACKAGED);
    expect(urls.every((u) => u.startsWith("https://fonts.test/latin/"))).toBe(true);
  });

  it("fails when the module cannot be had, so that the next call tries again", async () => {
    workerSaying({ type: "unavailable", message: "no module" });
    await expect(pdf().prefetch!("/assets/")).rejects.toThrow("no module");
  });
});
