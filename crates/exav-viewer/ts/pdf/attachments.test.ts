import { afterEach, describe, expect, it, vi } from "vitest";

import { downloadFile, setSaver } from "../core/save.js";
import { writable } from "../core/store.js";
import type { ArchiveController, Session } from "../core/types.js";
import { createAttachments, type AttachmentsHost } from "./attachments.js";
import { createFileList, PdfFileTooBig, type PdfFile } from "./files.js";

const bytes = (s: string) => new TextEncoder().encode(s);
const file = (name: string, content: string): PdfFile => ({
  name,
  size: content.length,
  read: async (max) => {
    if (max && content.length > max) throw new PdfFileTooBig();
    return bytes(content);
  },
});

/** The controller over `files`, and what it asked of the viewer. */
function mounted(files: PdfFile[], { format = "text" as string | null, maxBytes = 0 } = {}) {
  const host = document.createElement("div");
  const pages = document.createElement("div");
  host.append(pages);
  const session = { destroy: vi.fn(), resize: vi.fn() } as unknown as Session;
  const nested: string[] = [];
  let archive: ArchiveController | null = null;
  const ctx = {
    file: { id: "doc", name: "doc.pdf" },
    signal: new AbortController().signal,
    detector: { detectBytes: async () => format },
    mountNested: (_: HTMLElement, f: { name: string }) => {
      nested.push(f.name);
      return session;
    },
  } as unknown as AttachmentsHost["ctx"];
  const attachments = createAttachments({ host, ctx, maxBytes, opened: (a) => (archive = a) });
  const list = createFileList(0);
  attachments.follow(list.store);
  list.add(files.map((f) => ({ ...f, key: f.name })));
  return { attachments, host, pages, session, nested, archive: () => archive };
}

afterEach(() => setSaver(downloadFile));

describe("the files inside a PDF", () => {
  it("lists a file met twice once, and says when there are more than the most", () => {
    const list = createFileList(2);
    list.add([{ ...file("a", "1"), key: "1" }]);
    list.add([{ ...file("a", "1"), key: "1" }, { ...file("b", "2"), key: "2" }]);
    expect(list.store.get().capped).toBe(false);
    list.add([{ ...file("c", "3"), key: "3" }]);
    expect(list.store.get().files.map((f) => f.name)).toEqual(["a", "b"]);
    expect(list.store.get().capped).toBe(true);
  });

  it("shows one over the pages under its own name, and goes back", async () => {
    const m = mounted([file("folder/invoice.xml", "<a/>")]);
    expect(m.nested).toEqual([]);
    await m.attachments.controller.open(0);
    expect(m.nested).toEqual(["invoice.xml"]);
    expect(m.pages.style.visibility).toBe("hidden");
    expect(m.archive()!.get().of).toBe("pdf");
    m.archive()!.back();
    expect(m.archive()).toBeNull();
    expect(m.pages.style.visibility).toBe("");
    expect(m.host.children).toHaveLength(1);
    expect(m.session.destroy).toHaveBeenCalled();
  });

  it("says why one is not shown, and saves it all the same", async () => {
    const saved: unknown[] = [];
    setSaver((name, data, of) => saved.push([name, new TextDecoder().decode(data), of]));
    const m = mounted([file("data.bin", "xyz")], { format: null });
    await m.attachments.controller.open(0);
    expect(m.attachments.controller.get().failed).toEqual({ id: 0, key: "archive_no_reader" });
    expect(m.archive()).toBeNull();
    await m.attachments.controller.save(0);
    expect(saved).toEqual([["data.bin", "xyz", "pdf"]]);
  });

  it("refuses one past the most bytes", async () => {
    const saved = vi.fn();
    setSaver(saved);
    const m = mounted([file("big.txt", "12345")], { maxBytes: 4 });
    await m.attachments.controller.save(0);
    expect(saved).not.toHaveBeenCalled();
    expect(m.attachments.controller.get().failed).toEqual({ id: 0, key: "attachment_too_big" });
  });

  it("forgets the files of the document before", async () => {
    const m = mounted([file("a.txt", "a")]);
    await m.attachments.controller.open(0);
    m.attachments.follow(writable({ files: [], capped: false }));
    expect(m.attachments.controller.get().items).toEqual([]);
    expect(m.archive()).toBeNull();
  });
});
