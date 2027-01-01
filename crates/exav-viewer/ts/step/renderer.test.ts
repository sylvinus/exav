// @vitest-environment node
// (jsdom's Blob has no `stream`.)
import { gzipSync } from "node:zlib";

import { describe, expect, it } from "vitest";

import { TooLarge } from "../ifc/renderer.js";
import { unpack } from "./renderer.js";

const text = new TextEncoder().encode("ISO-10303-21;\n".repeat(1000));

describe("the bytes of a .stpz", () => {
  it("are inflated, and a file that is not gzipped is left as it is", async () => {
    expect(await unpack(new Uint8Array(gzipSync(text)), 0)).toEqual(text);
    const copy = await unpack(text, 1);
    expect(copy).toEqual(text);
    expect(copy.buffer).not.toBe(text.buffer);
  });

  it("are refused past the limit", async () => {
    const packed = new Uint8Array(gzipSync(text));
    await expect(unpack(packed, text.length - 1)).rejects.toThrow(TooLarge);
    expect(await unpack(packed, text.length)).toEqual(text);
  });
});
