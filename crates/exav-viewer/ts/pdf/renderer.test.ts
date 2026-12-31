import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { createViewer } from "../core/viewer.js";
import { writable } from "../core/store.js";
import type { FormatPlugin, Session } from "../core/types.js";
import type { AskPassword, LoadedPdf, PdfEngine } from "./engine.js";
import { pdf, type PdfOptions } from "./index.js";
import type { Reader } from "./reader.js";
import { pagesRenderer } from "./renderer.js";

/** What the engine opens next: `ask` as the renderer gives it. */
let opens: (ask: AskPassword) => Promise<LoadedPdf>;
const revealed: number[] = [];

vi.mock("./exav/index.js", () => ({ createPdfEngine: () => ({ open: (_source: unknown, _signal: AbortSignal, ask: AskPassword) => opens(ask) }) }));
vi.mock("./reader.js", async (original) => {
  const real = await original<typeof import("./reader.js")>();
  return {
    ...real,
    createReader: (...args: Parameters<typeof real.createReader>): Reader => ({ ...real.createReader(...args), reveal: (page) => void revealed.push(page) }),
  };
});

beforeAll(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  globalThis.IntersectionObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof IntersectionObserver;
});

/** A document of two pages, with a match of any query on each. */
const doc = (): LoadedPdf => ({
  numPages: 2,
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
  findOnPage: async () => [[{ x: 0.1, y: 0.1, width: 0.1, height: 0.1 }]],
  labels: async () => null,
  destroy: () => {},
});

const file = (name: string) => ({ id: "doc", name, format: "pdf" as const, source: { bytes: new Uint8Array([1]) } });

let session: Session | undefined;
afterEach(() => {
  session?.destroy();
  revealed.length = 0;
});

async function mounted(): Promise<Session> {
  opens = async () => doc();
  const s = createViewer({ plugins: [pdf()] }).mount(document.body.appendChild(document.createElement("div")), file("one.pdf"));
  session = s;
  await vi.waitFor(() => expect(s.controllers.get().find).toBeTruthy());
  return s;
}

describe("the comments of a Word file", () => {
  const comment = (page: number, n: number) => ({ id: `${page}.${n}`, page, type: "Comment", author: "A", date: "", text: "t", area: null, replies: [] });
  const commented = (known: "all" | "cut", per = 1): LoadedPdf => ({ ...doc(), commentsKnown: known, comments: async (page) => Array.from({ length: per }, (_, i) => comment(page, i)) });
  const word = async (first: LoadedPdf, options: PdfOptions = {}) => {
    opens = async () => first;
    const plugin = { ...pdf(options), load: async () => pagesRenderer<PdfOptions>(() => ({ open: () => opens(async () => "") }) as unknown as PdfEngine,"office") } as FormatPlugin;
    const s = createViewer({ plugins: [plugin] }).mount(document.body.appendChild(document.createElement("div")), file("one.pdf"));
    session = s;
    await vi.waitFor(() => expect(s.status.get().phase).toBe("ready"));
    return s;
  };

  it("have a controller when the document has some, also one shown in its place", async () => {
    const s = await word(doc());
    expect(s.controllers.get().comments).toBeUndefined();
    opens = async () => commented("cut");
    expect(await s.replace(file("two.pdf"))).toBe(true);
    const comments = s.controllers.get().comments!;
    expect(comments.known).toBe(true);
    comments.subscribe(() => {});
    await vi.waitFor(() => expect(comments.get()).toMatchObject({ reading: false, capped: true }));
    expect(comments.get().items.map((n) => n.id)).toEqual(["1.0", "2.0"]);
    opens = async () => doc();
    expect(await s.replace(file("three.pdf"))).toBe(true);
    expect(s.controllers.get().comments).toBeUndefined();
    expect(s.controllers.get().pages).toBeTruthy();
  });

  it("are left out by the option", async () => {
    const s = await word(commented("all"), { comments: false });
    expect(s.controllers.get().comments).toBeUndefined();
  });

  it("are read again when the whole document follows its first pages", async () => {
    const more = writable<LoadedPdf | "failed" | null>(null);
    const s = await word({ ...commented("all"), more });
    const comments = s.controllers.get().comments!;
    comments.subscribe(() => {});
    await vi.waitFor(() => expect(comments.get()).toMatchObject({ reading: false, items: [{ id: "1.0" }, { id: "2.0" }] }));
    more.set(commented("all", 2));
    await vi.waitFor(() => expect(comments.get().items.map((n) => n.id)).toEqual(["1.0", "1.1", "2.0", "2.1"]));
  });
});

describe("a PDF replaced by another", () => {
  it("looks for the query again without moving the view", async () => {
    const s = await mounted();
    const find = s.controllers.get().find!;
    find.setQuery("a");
    await vi.waitFor(() => expect(find.get()).toMatchObject({ searching: false, count: 2 }));
    expect(revealed).toEqual([1]);
    expect(await s.replace(file("two.pdf"))).toBe(true);
    await vi.waitFor(() => expect(find.get()).toMatchObject({ searching: false, count: 2 }));
    expect(revealed).toEqual([1]);
  });

  it("is shown once its password is given, and its question goes when another is asked for instead", async () => {
    const s = await mounted();
    opens = async (ask) => (await ask(false), doc());
    const first = s.replace(file("locked.pdf"));
    await vi.waitFor(() => expect(s.status.get().phase).toBe("password"));
    const status = s.status.get();
    if (status.phase === "password") status.reply!("x");
    expect(await first).toBe(true);
    expect([s.status.get().phase, s.file.name]).toEqual(["ready", "locked.pdf"]);

    const second = s.replace(file("locked-too.pdf"));
    await vi.waitFor(() => expect(s.status.get().phase).toBe("password"));
    opens = async () => doc();
    expect(await s.replace(file("open.pdf"))).toBe(true);
    expect(await second).toBe(true);
    expect([s.status.get().phase, s.file.name]).toEqual(["ready", "open.pdf"]);
  });

  it("closes the document whose sizes come after the session is closed", async () => {
    const s = await mounted();
    let answer!: () => void;
    const asked = new Promise<void>((resolve) => {
      opens = async () => ({
        ...doc(),
        pageSize: () => (resolve(), new Promise((sized) => (answer = () => sized({ width: 600, height: 800 })))),
        numPages: 1,
        destroy: () => void closed.push("late"),
      });
    });
    const closed: string[] = [];
    const replaced = s.replace(file("late.pdf")).catch(() => false);
    await asked;
    s.destroy();
    answer();
    await replaced;
    await vi.waitFor(() => expect(closed).toEqual(["late"]));
  });
});
