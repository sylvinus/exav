// @vitest-environment node
import { describe, expect, it } from "vitest";

import type { FileTree } from "../core/types.js";
import { DEFAULT_MAX_BUFFER_BYTES, readBuffers } from "./buffers.js";

/** A glTF beside two buffer files of 100 bytes each. */
const tree: FileTree = {
  path: "scene.gltf",
  paths: ["scene.gltf", "a.bin", "b.bin"],
  open: async () => ({ bytes: new Uint8Array(100) }),
};
const read = (max: number) => readBuffers(tree, ["a.bin", "b.bin"], new AbortController().signal, max).then((files) => files.map((f) => f.name));

describe("readBuffers", () => {
  it("reads the buffer files up to the limit and leaves the rest out", async () => {
    expect(await read(150)).toEqual(["a.bin"]);
    expect(await read(200)).toEqual(["a.bin", "b.bin"]);
  });

  it("reads them all when the limit is 0", async () => {
    expect(await read(0)).toEqual(["a.bin", "b.bin"]);
  });

  it("leaves them all out for a limit that is negative or not a number", async () => {
    expect(await read(-1)).toEqual([]);
    expect(await read(NaN)).toEqual([]);
  });

  it("reads a name as it is written when it is not percent-encoded, as an OBJ's are", async () => {
    const named: FileTree = { path: "m.obj", paths: ["m.obj", "a%20b.mtl", "a b.mtl"], open: async (p) => ({ bytes: new Uint8Array(p === "a b.mtl" ? 7 : 5) }) };
    const sizes = async (encoded: boolean) => (await readBuffers(named, ["a%20b.mtl"], new AbortController().signal, 0, encoded)).map((f) => f.bytes.byteLength);
    expect(await sizes(true)).toEqual([7]);
    expect(await sizes(false)).toEqual([5]);
  });

  it("has a default of 1 GiB", () => {
    expect(DEFAULT_MAX_BUFFER_BYTES).toBe(1024 ** 3);
  });
});
