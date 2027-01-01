import { expect, it, vi } from "vitest";

import type { ArchiveController, RenderContext } from "../core/types.js";
import "../test/blob.js";
import type { ArchiveOptions } from "./index.js";
import { renderer } from "./renderer.js";

const extract = vi.hoisted(() => vi.fn(async (_index: number) => Promise.reject(new Error("file count > 2"))));

// What @exav/unpack-wasm 0.0.4 lists of an archive of more than `maxMembers`.
vi.mock("@exav/unpack-wasm", () => ({
  Archive: {
    open: async () => ({
      list: async () => [
        { name: "a.txt", index: 0, compressedSize: 1, uncompressedSize: 1, encrypted: false, synthetic: false },
        { name: "dir/", index: 1, compressedSize: 0, uncompressedSize: 0, encrypted: false, synthetic: false },
        { name: "<file count > 2>", data: new Uint8Array(), encrypted: false, unsupported: "file count > 2" },
      ],
      extract,
      close: async () => {},
    }),
  },
}));

it("lists the entry of a limit under its own index, so that opening it opens no other member", async () => {
  const blob = new Blob(["x"]);
  const ctx = {
    file: { id: "1", name: "a.tar", source: { blob } },
    options: {},
    source: { blob: async () => blob },
    signal: new AbortController().signal,
    status() {},
  } as unknown as RenderContext<ArchiveOptions>;
  const handle = await renderer.mount(document.createElement("div"), ctx);
  const archive = handle.controllers.archive as ArchiveController;
  expect(archive.get().members.map((m) => [m.index, m.uncompressedSize])).toEqual([
    [0, 1],
    [2, -1],
  ]);
  await archive.open(2);
  expect(extract).toHaveBeenLastCalledWith(2);
  expect(archive.get().refused).toEqual({ key: "archive_failed_member" });
});
