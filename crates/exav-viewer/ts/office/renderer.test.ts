/**
 * Large decks and documents are laid out progressively by the engines (the
 * first slides or pages show while the rest is laid out); short ones are
 * not, and a layout that fails once something is on screen leaves it there.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { RenderContext, Status } from "../core/types.js";
import { deckOf, documentOf } from "../test/zip-members.js";
import { DEFAULT_MAX_ARCHIVE_ENTRIES, type OfficeOptions } from "./index.js";
import { PROGRESSIVE_DOCUMENT_BYTES, PROGRESSIVE_SLIDES } from "./progressive.js";
import { openTailReader, type TailReader } from "./zip-engine.js";
import { DamagedPackage } from "./zip.js";

type Options = Record<string, unknown>;

const drawing = vi.hoisted(() => ({ inFlight: 0, most: 0 }));

/** The options each engine was constructed with, in order. */
const made: { engine: "pptx" | "docx" | "xlsx"; options: Options }[] = [];

/** The bytes each engine was given to load, in order. */
const loaded: ArrayBuffer[] = [];

/** What the engine reports to `onLayoutComplete` while it loads, if anything. */
let duringLoad: Error | undefined;

vi.mock("@silurus/ooxml/pptx", () => ({
  PptxViewer: class {
    constructor(_canvas: HTMLCanvasElement, options: Options) {
      made.push({ engine: "pptx", options });
    }
    async load(data: ArrayBuffer) {
      loaded.push(data);
      if (duringLoad) (made.at(-1)!.options.onLayoutComplete as (e: Error) => void)(duringLoad);
    }
    async fitPage() {}
    destroy() {}
  },
}));

vi.mock("@silurus/ooxml/docx", () => ({
  DocxDocument: class {
    // The pages in flight at once: the viewer's queue is what keeps it at one.
    async renderPageToBitmap() {
      drawing.most = Math.max(drawing.most, ++drawing.inFlight);
      await new Promise((done) => setTimeout(done, 2));
      drawing.inFlight--;
      return null;
    }
  },
  DocxScrollViewer: class {
    constructor(_root: HTMLElement, options: Options) {
      made.push({ engine: "docx", options });
    }
    async load(data: ArrayBuffer) {
      loaded.push(data);
    }
    getScale() {
      return 1;
    }
    destroy() {}
  },
}));

vi.mock("@silurus/ooxml/xlsx", () => ({
  XlsxSheetViewer: class {
    sheetNames: string[] = [];
    sheetIndex = 0;
    constructor(_canvas: HTMLCanvasElement, options: Options) {
      made.push({ engine: "xlsx", options });
    }
    async load(data: ArrayBuffer) {
      loaded.push(data);
    }
    getScale() {
      return 1;
    }
    destroy() {}
  },
}));

// The ZIP reader in this process: the page has it in a worker.
vi.mock("./zip-engine.js", async () => ({ openTailReader: vi.fn((await import("../test/sniff.js")).openTailReader) }));

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", class { observe() {} disconnect() {} });
  vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  made.length = 0;
  loaded.length = 0;
  duringLoad = undefined;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function start(kind: "pptx" | "docx" | "xlsx", bytes: Uint8Array, given: OfficeOptions = {}) {
  const { rendererFor } = await import("./renderer.js");
  const statuses: Status[] = [];
  const ctx = {
    options: given,
    source: { bytes: async () => bytes },
    signal: new AbortController().signal,
    status: (s: Status) => statuses.push(s),
  } as unknown as RenderContext<OfficeOptions>;
  const mounted = await rendererFor(kind).mount(document.createElement("div"), ctx);
  return { mounted, statuses };
}

async function mount(kind: "pptx" | "docx", bytes: Uint8Array, given: OfficeOptions = {}) {
  return { ...(await start(kind, bytes, given)), options: made.at(-1)!.options };
}

describe("a deck", () => {
  it("is laid out progressively from PROGRESSIVE_SLIDES slides", async () => {
    const { options } = await mount("pptx", deckOf(PROGRESSIVE_SLIDES));
    expect(options.progressiveLayout).toBe(true);
    expect(options.onLayoutComplete).toBeTypeOf("function");
  });

  it("is laid out whole below that", async () => {
    const { options } = await mount("pptx", deckOf(PROGRESSIVE_SLIDES - 1));
    expect(options.progressiveLayout).toBeUndefined();
    expect(options.onLayoutComplete).toBeUndefined();
  });

  it("stays on screen, flagged partial, when its layout fails afterwards", async () => {
    const { statuses, options } = await mount("pptx", deckOf(PROGRESSIVE_SLIDES));
    expect(statuses.at(-1)).toEqual({ phase: "ready" });
    (options.onLayoutComplete as (e?: unknown) => void)(new Error("slide 40 is damaged"));
    expect(statuses.at(-1)).toEqual({ phase: "ready", partial: true });
    expect(console.warn).toHaveBeenCalledWith("office: pptx", expect.any(Error));
  });

  it("is flagged partial too when its layout fails before the viewer is ready", async () => {
    duringLoad = new Error("slide 2 is damaged");
    const { statuses } = await mount("pptx", deckOf(PROGRESSIVE_SLIDES));
    expect(statuses).toEqual([{ phase: "loading" }, { phase: "ready", partial: true }]);
  });

  it("is not flagged when its layout completes", async () => {
    const { statuses, options } = await mount("pptx", deckOf(PROGRESSIVE_SLIDES));
    (options.onLayoutComplete as (e?: unknown) => void)();
    expect(statuses).toEqual([{ phase: "loading" }, { phase: "ready" }]);
  });
});

describe("a document", () => {
  it("is laid out progressively from PROGRESSIVE_DOCUMENT_BYTES of body", async () => {
    const { options } = await mount("docx", documentOf(PROGRESSIVE_DOCUMENT_BYTES));
    expect(options.progressiveLayout).toBe(true);
    expect(options.onLayoutComplete).toBeTypeOf("function");
  });

  it("is laid out whole below that", async () => {
    const { options } = await mount("docx", documentOf(PROGRESSIVE_DOCUMENT_BYTES - 1));
    expect(options.progressiveLayout).toBeUndefined();
  });

  it("stays on screen, flagged partial, when its layout fails afterwards", async () => {
    const { statuses, options } = await mount("docx", documentOf(PROGRESSIVE_DOCUMENT_BYTES));
    (options.onLayoutComplete as (e?: unknown) => void)(new Error("layout failed"));
    expect(statuses.at(-1)).toEqual({ phase: "ready", partial: true });
  });
});

describe("a document's pages", () => {
  it("are drawn one at a time: the engine's document class is queued before the viewer is made", async () => {
    await mount("docx", documentOf(1));
    const { DocxDocument } = await import("@silurus/ooxml/docx");
    drawing.most = 0;
    const doc = new (DocxDocument as unknown as new () => { renderPageToBitmap(page: number): Promise<unknown> })();
    await Promise.all([doc.renderPageToBitmap(0), doc.renderPageToBitmap(1)]);
    expect(drawing.most).toBe(1);
  });
});

describe("the archive entry limit", () => {
  it("is DEFAULT_MAX_ARCHIVE_ENTRIES unless the host gives one", async () => {
    const { options } = await mount("pptx", deckOf(1));
    expect(options.resourceLimits).toEqual({ maxArchiveEntries: DEFAULT_MAX_ARCHIVE_ENTRIES });
  });

  it("is the host's maxArchiveEntries, for decks and documents", async () => {
    const deck = await mount("pptx", deckOf(1), { maxArchiveEntries: 50000 });
    expect(deck.options.resourceLimits).toEqual({ maxArchiveEntries: 50000 });
    const doc = await mount("docx", documentOf(1), { maxArchiveEntries: 50000 });
    expect(doc.options.resourceLimits).toEqual({ maxArchiveEntries: 50000 });
  });
});

describe("a package whose ZIP directory cannot be read", () => {
  // The start of a ZIP and nothing after: a download cut short.
  const cut = Uint8Array.from([0x50, 0x4b, 3, 4, ...new Array<number>(200).fill(7)]);
  const packages = { docx: documentOf(1), xlsx: documentOf(1), pptx: deckOf(1) };

  for (const kind of ["docx", "xlsx", "pptx"] as const) {
    it(`ends the ${kind} in the viewer's own damaged error, before the engine has its bytes`, async () => {
      const { statuses } = await start(kind, cut);
      expect(statuses.at(-1)).toMatchObject({ phase: "error", error: { code: "damaged", cause: expect.any(DamagedPackage) } });
      expect(statuses).not.toContainEqual({ phase: "ready" });
      expect(made).toEqual([]);
      expect(loaded).toEqual([]);
    });

    it(`still gives the ${kind} engine a package with bytes after its end record, which it judges`, async () => {
      const bytes = packages[kind];
      const { statuses } = await start(kind, Uint8Array.from([...bytes, 10, 0]));
      expect(statuses.at(-1)).toEqual({ phase: "ready" });
      expect(made).toHaveLength(1);
      // Cut at the end record, which is what the engines' strict check needs.
      expect(loaded.map((b) => b.byteLength)).toEqual([bytes.length]);
    });
  }

  it("leaves what is not the start of a ZIP to the engine and the viewer's own checks", async () => {
    const { statuses } = await start("docx", new TextEncoder().encode("just some text, no package\n"));
    expect(statuses.at(-1)).toEqual({ phase: "ready" });
    expect(made).toHaveLength(1);
  });

  it("is not called damaged when the reader itself fails: the engine gets the file as it came", async () => {
    const trapped: TailReader = {
      read: () => Promise.reject(new WebAssembly.RuntimeError("unreachable")),
      format: () => Promise.reject(new WebAssembly.RuntimeError("unreachable")),
      close() {},
    };
    vi.mocked(openTailReader).mockImplementationOnce(() => trapped);
    const { statuses } = await start("docx", cut);
    expect(statuses.at(-1)).toEqual({ phase: "ready" });
    expect(loaded.map((b) => b.byteLength)).toEqual([cut.length]);
  });
});
