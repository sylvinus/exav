import { afterEach, expect, it, vi } from "vitest";

import type { RenderContext, Status } from "../../core/types.js";
import type { LoadedPdf } from "../../pdf/engine.js";
import type { OfficeViewOptions } from "./options.js";
import { slidesRenderer } from "./slides-renderer.js";

const engine = vi.hoisted(() => ({ doc: {} as unknown, lose: (_: Error) => {} }));
vi.mock("./engine.js", () => ({
  createDeckWorker: vi.fn(),
  createOfficeEngine: (...a: unknown[]) => {
    engine.lose = a[4] as (error: Error) => void;
    return { open: async () => engine.doc };
  },
}));

type Link = Awaited<ReturnType<LoadedPdf["links"]>>[number];

async function mounted(links: (page: number) => Promise<Link[]>) {
  engine.doc = {
    numPages: 2,
    pageSize: async () => ({ width: 100, height: 50 }),
    renderPageTo: () => Promise.reject(new Error("stopped")),
    cancelRender() {},
    textLayer: () => ({ done: Promise.resolve(), cancel() {} }),
    links,
    destroy() {},
  };
  const said: Status[] = [];
  const host = document.body.appendChild(document.createElement("div"));
  const ctx = { source: { bytes: async () => new Uint8Array(4) }, signal: new AbortController().signal, status: (s: Status) => said.push(s), file: { name: "a.pptx" }, options: {} } as unknown as RenderContext<OfficeViewOptions>;
  const at = await slidesRenderer.mount(host, ctx);
  return { host, said, at, goTo: at.controllers.pages!.goTo! };
}

afterEach(() => vi.restoreAllMocks());

it("a slide left and come back to has its links once", async () => {
  const waiting: (() => void)[] = [];
  const link: Link = { url: "https://example.com/", areas: [{ x: 0, y: 0, width: 1, height: 1 }] };
  const { host, at, goTo } = await mounted((page) => new Promise((resolve) => waiting.push(() => resolve(page === 1 ? [link] : []))));
  await goTo(2);
  await goTo(1);
  for (const answer of waiting) answer();
  await new Promise((resolve) => setTimeout(resolve));
  expect(host.querySelectorAll(".exav-viewer-pdf-link")).toHaveLength(1);
  at.destroy();
});

it("says that the engine stopped, which leaves every other slide empty", async () => {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(200);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(100);
  const { said, at, goTo } = await mounted(async () => []);
  const cause = new Error("no answer within 5 ms");
  engine.lose(cause);
  await goTo(2);
  await new Promise((resolve) => setTimeout(resolve));
  expect(said.at(-1)).toEqual({ phase: "error", error: { code: "office", cause } });
  at.destroy();
});
