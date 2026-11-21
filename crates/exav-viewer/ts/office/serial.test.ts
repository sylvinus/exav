import { describe, expect, it } from "vitest";

import { oneRenderAtATime } from "./serial.js";

/** A document class whose pages take a turn of the event loop, counting how many are in flight at once. */
function documents() {
  const seen = { inFlight: 0, most: 0, order: [] as string[] };
  class Document {
    constructor(readonly name: string) {}
    async renderPageToBitmap(page: number, fail = false): Promise<string> {
      seen.inFlight += 1;
      seen.most = Math.max(seen.most, seen.inFlight);
      seen.order.push(`${this.name}${page}`);
      await new Promise((done) => setTimeout(done, 5));
      seen.inFlight -= 1;
      if (fail) throw new Error(`page ${page} failed`);
      return `${this.name}${page}`;
    }
  }
  return { Document, seen };
}

describe("oneRenderAtATime", () => {
  it("has the pages of a document drawn one after the other, in the order asked, and gives each its own answer", async () => {
    const { Document, seen } = documents();
    oneRenderAtATime(Document as never);
    const doc = new Document("a");
    const answers = await Promise.all([doc.renderPageToBitmap(0), doc.renderPageToBitmap(1), doc.renderPageToBitmap(2)]);
    expect(answers).toEqual(["a0", "a1", "a2"]);
    expect(seen.most).toBe(1);
    expect(seen.order).toEqual(["a0", "a1", "a2"]);
  });

  it("does not stop the queue at a page that failed, and rejects that page alone", async () => {
    const { Document } = documents();
    oneRenderAtATime(Document as never);
    const doc = new Document("a");
    const results = await Promise.allSettled([doc.renderPageToBitmap(0, true), doc.renderPageToBitmap(1)]);
    expect(results.map((r) => r.status)).toEqual(["rejected", "fulfilled"]);
    expect(await doc.renderPageToBitmap(2)).toBe("a2");
  });

  it("keeps a queue for each document", async () => {
    const { Document, seen } = documents();
    oneRenderAtATime(Document as never);
    await Promise.all([new Document("a").renderPageToBitmap(0), new Document("b").renderPageToBitmap(0)]);
    expect(seen.most).toBe(2);
  });

  it("wraps the class once, however often it is asked", async () => {
    const { Document, seen } = documents();
    oneRenderAtATime(Document as never);
    const wrapped = Document.prototype.renderPageToBitmap;
    oneRenderAtATime(Document as never);
    expect(Document.prototype.renderPageToBitmap).toBe(wrapped);
    const doc = new Document("a");
    await Promise.all([doc.renderPageToBitmap(0), doc.renderPageToBitmap(1)]);
    expect(seen.order).toEqual(["a0", "a1"]);
  });
});

describe("the Word engine's own class", () => {
  it("is made to draw one page at a time", async () => {
    const { DocxDocument } = await import("@silurus/ooxml/docx");
    const before = DocxDocument.prototype.renderPageToBitmap;
    oneRenderAtATime(DocxDocument);
    expect(DocxDocument.prototype.renderPageToBitmap).not.toBe(before);
  });
});
