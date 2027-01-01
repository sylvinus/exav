// The worker's script, run in this realm on a module that does what each test says.
import { afterEach, expect, it, vi } from "vitest";

import type { FromWorker, ToWorker } from "./protocol.js";

const pdf = vi.hoisted(() => ({
  default: async () => {},
  open: () => '{"pages":1,"warnings":[]}',
  pageSize: () => [10, 10],
  setLayers: (_off: string) => {},
  feed: () => {},
  addFont: () => {},
  keepPictures: vi.fn(),
}));
vi.mock("../../../wasm/exav_viewer_pdf.js", () => pdf);

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.resetModules();
});

async function worker() {
  const said: FromWorker[] = [];
  const self = { postMessage: (m: FromWorker) => said.push(m), onmessage: null as null | ((e: { data: ToWorker }) => void) };
  vi.stubGlobal("self", self);
  await import("./exav.worker.js");
  const tell = (data: ToWorker) => self.onmessage!({ data });
  tell({ type: "open", data: new ArrayBuffer(1) });
  await vi.waitFor(() => expect(said.at(-1)?.type).toBe("opened"));
  return { said, tell };
}

it("tells the module how many bytes of pictures to keep before it opens the document", async () => {
  const opened = vi.spyOn(pdf, "open");
  const { tell } = await worker();
  expect(pdf.keepPictures).not.toHaveBeenCalled();
  tell({ type: "open", data: new ArrayBuffer(1), keepPictures: 0 });
  await vi.waitFor(() => expect(opened).toHaveBeenCalledTimes(2));
  expect(pdf.keepPictures).toHaveBeenCalledExactlyOnceWith(0);
  expect(pdf.keepPictures.mock.invocationCallOrder[0]).toBeLessThan(opened.mock.invocationCallOrder[1]!);
});

it.each([
  ["feed", { type: "feed", offset: 0, data: new ArrayBuffer(1) }],
  ["addFont", { type: "add-font", name: "a", data: new ArrayBuffer(1) }],
  ["setLayers", { type: "set-layers", off: "" }],
] as const)("says that the module trapped in %s, which no job waits for", async (call, message) => {
  const { said, tell } = await worker();
  vi.spyOn(pdf, call).mockImplementation(() => {
    throw new WebAssembly.RuntimeError("unreachable");
  });
  tell(message);
  await vi.waitFor(() => expect(said.at(-1)).toEqual({ type: "trapped", id: null, message: "unreachable" }));
});
