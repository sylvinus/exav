import { expect, it, vi } from "vitest";

import type { RenderContext, Status } from "../../core/types.js";
import { zipOf } from "../../test/zip-members.js";
import type { OfficeViewOptions } from "./options.js";
import { sayingDamaged } from "./renderer.js";

vi.mock("../zip-engine.js", () => import("../../test/sniff.js"));

const failure = new Error("the engine's own words");

async function outcome(bytes: Uint8Array, signal = new AbortController().signal) {
  const said: Status[] = [];
  const host = document.createElement("div");
  const renderer = sayingDamaged({
    async mount(at) {
      at.append("half drawn");
      throw failure;
    },
  });
  const ctx = { source: { bytes: async () => bytes }, signal, status: (s: Status) => said.push(s) } as unknown as RenderContext<OfficeViewOptions>;
  const thrown = await Promise.resolve(renderer.mount(host, ctx)).then(() => null, (e: unknown) => e);
  return { thrown, said, left: host.textContent };
}

const stopped = Object.assign(new Uint8Array(700_000), { 0: 0x50, 1: 0x4b, 2: 3, 3: 4 });

it("a package that fails to open and has no directory is damaged", async () => {
  expect(await outcome(stopped)).toEqual({ thrown: null, said: [{ phase: "error", error: { code: "damaged", cause: failure } }], left: "" });
});

it("any other failure stays the engine's", async () => {
  expect(await outcome(Object.assign(zipOf([["word/document.xml", 1]]), { 0: 0x50, 1: 0x4b }))).toMatchObject({ thrown: failure, said: [] });
  expect(await outcome(new Uint8Array(100))).toMatchObject({ thrown: failure, said: [] });
  expect(await outcome(stopped, AbortSignal.abort())).toMatchObject({ thrown: failure, said: [] });
});
