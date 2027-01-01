// A trap of the package's module in the ranged worker: ranged.ts and
// ranges.worker.ts as they are, on a package whose module traps.
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { openRanged } from "./ranged.js";

const state = vi.hoisted(() => ({
  /** The module of the running worker has trapped. */
  crashed: false,
  /** `maxExtractedBytes` of each archive opened. */
  budgets: [] as number[],
  trapOnOpen: false,
}));

// As @exav/unpack-wasm behaves: after a trap, `open` refuses a reader and the
// functions that only run in the page throw.
vi.mock("@exav/unpack-wasm", () => {
  const trap = () => {
    state.crashed = true;
    throw new Error("the decoder trapped on this archive: unreachable");
  };
  return {
    default: async () => {},
    isVolumePart: () => {
      if (state.crashed) throw new Error("the decoder trapped earlier in this page, and isVolumePart only runs in the page: reload it");
      return false;
    },
    Archive: {
      open: async (reader: { read(offset: number, length: number): Uint8Array }, limits: { maxExtractedBytes: number }) => {
        if (state.crashed) throw new Error("reload the page to use a reader");
        if (state.trapOnOpen) trap();
        state.budgets.push(limits.maxExtractedBytes);
        return {
          format: () => "Tar",
          list: async () => [{ name: "a", index: 0 }],
          // Member 1 traps, member 2 is an ordinary error, member 3 traps
          // after a read of bytes not fetched yet.
          extract: async (index: number) => {
            if (index === 3) {
              try {
                reader.read(70_000, 10);
              } catch {
                trap();
              }
            }
            if (index === 1) trap();
            if (index === 2) throw new Error("index 2 out of bounds");
            return { name: "a", bytes: new Uint8Array(3), encrypted: false, unsupported: "" };
          },
          close: async () => {},
        };
      },
    },
  };
});

/** ranges.worker.ts in this realm: one copy of it for each Worker made. */
class LocalWorker {
  static made: LocalWorker[] = [];
  terminated = false;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: { message: string }) => void) | null = null;
  #script: Promise<(e: { data: unknown }) => void>;

  constructor() {
    LocalWorker.made.push(this);
    state.crashed = false;
    const self = {
      // Read where Vite has rewritten the worker's URL.
      location: window.location,
      postMessage: (data: unknown) => queueMicrotask(() => this.terminated || this.onmessage?.({ data })),
      onmessage: null as unknown,
    };
    this.#script = (async () => {
      vi.stubGlobal("self", self);
      vi.resetModules();
      await import("./ranges.worker.js");
      return self.onmessage as (e: { data: unknown }) => void;
    })();
  }
  postMessage(data: unknown) {
    void this.#script.then((run) => this.terminated || run({ data }));
  }
  terminate() {
    this.terminated = true;
  }
}

beforeEach(() => {
  vi.stubGlobal("Worker", LocalWorker);
  LocalWorker.made = [];
  Object.assign(state, { crashed: false, budgets: [], trapOnOpen: false });
});
afterEach(() => vi.unstubAllGlobals());

const ranges = { size: 100, read: async (_offset: number, length: number) => new Uint8Array(length) };
const open = (signal = new AbortController().signal) => openRanged(ranges, { maxExtractedBytes: 100 }, signal);
const terminated = () => LocalWorker.made.map((w) => w.terminated);

it("fails the member that trapped, and opens the archive again with what is left of the budget", async () => {
  const archive = await open();
  await archive.extract(0);
  await expect(archive.extract(1)).rejects.toThrow("trapped on this archive");
  expect(terminated()).toEqual([true]);
  expect((await archive.extract(0)).bytes).toHaveLength(3);
  expect(await archive.list()).toHaveLength(1);
  expect(terminated()).toEqual([true, false]);
  expect(state.budgets).toEqual([100, 97]);

  // What both workers extracted counts against the third.
  await expect(archive.extract(1)).rejects.toThrow("trapped");
  await archive.list();
  expect(state.budgets).toEqual([100, 97, 94]);
  await archive.close();
  expect(terminated()).toEqual([true, true, true]);
});

it("reports a trap on bytes not fetched yet as a trap, with no other round", async () => {
  const archive = await openRanged({ ...ranges, size: 200_000 }, { maxExtractedBytes: 100 }, new AbortController().signal);
  await expect(archive.extract(3)).rejects.toThrow("trapped on this archive");
  expect(terminated()).toEqual([true]);
});

it("runs an operation waiting behind the one that trapped in the new worker", async () => {
  const archive = await open();
  const [bad, good] = [archive.extract(1), archive.extract(0)];
  await expect(bad).rejects.toThrow("trapped");
  await expect(good).resolves.toMatchObject({ name: "a" });
});

it("an ordinary error keeps the worker", async () => {
  const archive = await open();
  await expect(archive.extract(2)).rejects.toThrow("out of bounds");
  await archive.extract(0);
  expect(terminated()).toEqual([false]);
});

it("fails the archive when opening it again traps", async () => {
  const archive = await open();
  await expect(archive.extract(1)).rejects.toThrow("trapped");
  state.trapOnOpen = true;
  await expect(archive.extract(0)).rejects.toThrow("trapped");
  await expect(archive.list()).rejects.toThrow("trapped");
  expect(terminated()).toEqual([true, true]);
  await archive.close();
});

it("fails to open when opening traps, with no second worker", async () => {
  state.trapOnOpen = true;
  await expect(open()).rejects.toThrow("trapped");
  expect(terminated()).toEqual([true]);
});

it("an abort stops the worker that replaced another, and none follows it", async () => {
  const abort = new AbortController();
  const archive = await open(abort.signal);
  await expect(archive.extract(1)).rejects.toThrow("trapped");
  await archive.extract(0);
  abort.abort();
  expect(terminated()).toEqual([true, true]);
  await expect(archive.extract(0)).rejects.toThrow("aborted");
  await archive.close();
  expect(LocalWorker.made).toHaveLength(2);
});

it("a closed archive starts no worker", async () => {
  const archive = await open();
  await expect(archive.extract(1)).rejects.toThrow("trapped");
  await archive.close();
  await expect(archive.extract(0)).rejects.toThrow("closed");
  expect(LocalWorker.made).toHaveLength(1);
});
