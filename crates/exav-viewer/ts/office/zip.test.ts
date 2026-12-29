import { describe, expect, it, vi } from "vitest";

import { compoundFile } from "../test/compound.js";
import { zipOf } from "../test/zip-members.js";
import { openTailReader, type TailReader } from "./zip-engine.js";
import { officeFormat, zipDirectory } from "./zip.js";

// The ZIP reader in this process: the page has it in a worker.
vi.mock("./zip-engine.js", async () => ({ openTailReader: vi.fn((await import("../test/sniff.js")).openTailReader) }));

describe("zipDirectory", () => {
  it("lists the members and their uncompressed sizes", async () => {
    const d = await zipDirectory(zipOf([["a/b.xml", 7], ["c", 0xfffff]]));
    expect(d?.members).toEqual(new Map([["a/b.xml", 7], ["c", 0xfffff]]));
  });

  it("gives nothing for what is not a ZIP, or whose directory does not add up", async () => {
    expect(await zipDirectory(new Uint8Array(100))).toBeNull();
    const bad = zipOf([["a", 1]]);
    // The directory's first header is not one.
    new DataView(bad.buffer, bad.byteOffset).setUint32(0, 0, true);
    expect(await zipDirectory(bad)).toBeNull();
  });

  it("reads a directory larger than the first tail it is given", async () => {
    const many = Array.from({ length: 30000 }, (_, i): [string, number] => [`ppt/slides/slide${i + 1}.xml`, i]);
    const z = zipOf(many);
    expect(z.length).toBeGreaterThan(1 << 20);
    const d = await zipDirectory(z);
    expect(d?.members.size).toBe(30000);
    expect(d?.members.get("ppt/slides/slide30000.xml")).toBe(29999);
  });
});

describe("zipDirectory's reader", () => {
  const trapped = (): TailReader & { closed: boolean } => ({
    closed: false,
    read: () => Promise.reject(new WebAssembly.RuntimeError("unreachable")),
    format: () => Promise.reject(new WebAssembly.RuntimeError("unreachable")),
    close() {
      this.closed = true;
    },
  });

  it("is closed when the file is done, whatever came of it", async () => {
    const real = (await import("../test/sniff.js")).openTailReader;
    let closes = 0;
    const counted = (): TailReader => {
      const inner = real();
      return {
        read: (tail, size) => inner.read(tail, size),
        format: (converter, bytes, names) => inner.format(converter, bytes, names),
        close() {
          closes += 1;
          inner.close();
        },
      };
    };
    vi.mocked(openTailReader).mockImplementationOnce(counted).mockImplementationOnce(counted);
    await zipDirectory(zipOf([["a", 1]]));
    await zipDirectory(new Uint8Array(10));
    expect(closes).toBe(2);
  });

  it("is not kept after it trapped: the next file has one of its own", async () => {
    const dead = trapped();
    vi.mocked(openTailReader).mockImplementationOnce(() => dead);
    await expect(zipDirectory(zipOf([["a", 1]]))).rejects.toThrow("unreachable");
    expect(dead.closed).toBe(true);
    const next = vi.mocked(openTailReader).mock.calls.length;
    const d = await zipDirectory(zipOf([["b", 2]]));
    expect(d?.members).toEqual(new Map([["b", 2]]));
    expect(vi.mocked(openTailReader).mock.calls.length).toBe(next + 1);
  });

  it("is closed at once when the session ends", async () => {
    const slow: TailReader & { closed: boolean } = {
      closed: false,
      read: () => new Promise(() => {}),
      format: () => new Promise(() => {}),
      close() {
        this.closed = true;
      },
    };
    vi.mocked(openTailReader).mockImplementationOnce(() => slow);
    const stop = new AbortController();
    void zipDirectory(zipOf([["a", 1]]), stop.signal).catch(() => {});
    stop.abort();
    expect(slow.closed).toBe(true);
  });
});

describe("officeFormat", () => {
  it("tells a ZIP by its directory and a compound file by its streams, for each converter", async () => {
    expect(await officeFormat("docs", zipOf([["[Content_Types].xml", 1], ["word/document.xml", 1]]))).toBe("docx");
    expect(await officeFormat("docs", compoundFile(["Workbook", "WordDocument"]))).toBe("doc");
    expect(await officeFormat("sheets", compoundFile(["Workbook", "WordDocument"]))).toBe("xls");
    expect(await officeFormat("slides", compoundFile(["Workbook", "WordDocument"]))).toBeNull();
    expect(await officeFormat("docs", new TextEncoder().encode("a,b\n1,2\n"))).toBeNull();
    expect(await officeFormat("docs", new TextEncoder().encode("{\\rtf1"))).toBe("rtf");
  });

  it("gives a compound file whole, its directory being anywhere in it", async () => {
    const given: number[] = [];
    const real = (await import("../test/sniff.js")).openTailReader;
    vi.mocked(openTailReader).mockImplementationOnce(() => {
      const inner = real();
      return { ...inner, format: (converter, bytes, names) => (given.push(bytes.length), inner.format(converter, bytes, names)) };
    });
    const file = compoundFile(["WordDocument"]);
    await officeFormat("docs", file);
    expect(given).toEqual([file.length]);
  });

  it("gives the start of any other file, as much of it as the rules look at", async () => {
    const given: number[] = [];
    const real = (await import("../test/sniff.js")).openTailReader;
    vi.mocked(openTailReader).mockImplementationOnce(() => {
      const inner = real();
      return { ...inner, format: (converter, bytes, names) => (given.push(bytes.length), inner.format(converter, bytes, names)) };
    });
    await officeFormat("docs", new Uint8Array(100_000));
    expect(given).toEqual([16384]);
  });

  it("reads a compound file the reader fails on as the converter its name chose, anything else as none, and fails when the session ended", async () => {
    const dead: TailReader = { read: () => Promise.reject(new Error("dead")), format: () => Promise.reject(new Error("dead")), close() {} };
    vi.mocked(openTailReader).mockImplementationOnce(() => dead);
    expect(await officeFormat("docs", compoundFile(["WordDocument"]))).toBe("doc");
    vi.mocked(openTailReader).mockImplementationOnce(() => dead);
    expect(await officeFormat("slides", compoundFile(["WordDocument"]))).toBe("ppt");
    vi.mocked(openTailReader).mockImplementationOnce(() => dead);
    expect(await officeFormat("sheets", compoundFile(["WordDocument"]))).toBe("xls");
    vi.mocked(openTailReader).mockImplementationOnce(() => dead);
    expect(await officeFormat("docs", new TextEncoder().encode("{\\rtf1"))).toBeNull();
    vi.mocked(openTailReader).mockImplementationOnce(() => dead);
    const stop = new AbortController();
    stop.abort();
    await expect(officeFormat("docs", compoundFile(["WordDocument"]), stop.signal)).rejects.toThrow("dead");
  });
});

