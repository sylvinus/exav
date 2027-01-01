import { afterEach, describe, expect, it, vi } from "vitest";

import { createWorkerHost, serve } from "./worker-host.js";

/** A worker that answers only when told to, and records being terminated. */
function fakeWorker() {
  const w = {
    onmessage: null as ((e: MessageEvent) => void) | null,
    onerror: null as ((e: ErrorEvent) => void) | null,
    sent: [] as { id: number; request: unknown }[],
    terminated: false,
    postMessage(message: { id: number; request: unknown }) {
      w.sent.push(message);
    },
    terminate() {
      w.terminated = true;
    },
    answer(id: number, value: unknown) {
      w.onmessage?.({ data: { id, ok: true, value } } as MessageEvent);
    },
  };
  return w;
}

describe("createWorkerHost", () => {
  it("stops a worker that does not answer in time, and starts a fresh one for the next request", async () => {
    const started: ReturnType<typeof fakeWorker>[] = [];
    const host = createWorkerHost<string, string>(() => {
      const w = fakeWorker();
      started.push(w);
      return w as unknown as Worker;
    });
    await expect(host.call("stuck", [], 30)).rejects.toThrow(/no answer within 30 ms/);
    expect(started).toHaveLength(1);
    expect(started[0]!.terminated).toBe(true);

    const next = host.call("fine", [], 1000);
    expect(started).toHaveLength(2);
    started[1]!.answer(started[1]!.sent[0]!.id, "drawn");
    await expect(next).resolves.toBe("drawn");
    expect(started[1]!.terminated).toBe(false);
  });

  it.each([0, Infinity, 2 ** 31])("sets no time limit on a request with %d", async (timeoutMs) => {
    vi.useFakeTimers();
    let worker: ReturnType<typeof fakeWorker> | null = null;
    const host = createWorkerHost<string, string>(() => (worker = fakeWorker()) as unknown as Worker);
    const call = host.call("long", [], timeoutMs);
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(worker!.terminated).toBe(false);
    worker!.answer(worker!.sent[0]!.id, "done");
    await expect(call).resolves.toBe("done");
    vi.useRealTimers();
  });

  it("leaves a worker that answered in time alone, its timer included", async () => {
    let worker: ReturnType<typeof fakeWorker> | null = null;
    const host = createWorkerHost<string, string>(() => (worker = fakeWorker()) as unknown as Worker);
    const call = host.call("quick", [], 20);
    worker!.answer(worker!.sent[0]!.id, "done");
    await expect(call).resolves.toBe("done");
    // Past the deadline the answered request must not terminate the worker.
    await new Promise((r) => setTimeout(r, 60));
    expect(worker!.terminated).toBe(false);
  });

  it("a request that could not be sent does not stop the worker of the others", async () => {
    let worker: ReturnType<typeof fakeWorker> | null = null;
    const host = createWorkerHost<string, string>(() => (worker = fakeWorker()) as unknown as Worker);
    const drawn = host.call("drawn");
    const post = worker!.postMessage;
    worker!.postMessage = () => {
      throw new Error("the buffer is detached");
    };
    await expect(host.call("detached", [], 20)).rejects.toThrow(/detached/);
    worker!.postMessage = post;
    await new Promise((r) => setTimeout(r, 60));
    expect(worker!.terminated).toBe(false);
    worker!.answer(worker!.sent[0]!.id, "done");
    await expect(drawn).resolves.toBe("done");
  });

  it("starts no worker once destroyed", async () => {
    let started = 0;
    const host = createWorkerHost<string, string>(() => (started++, fakeWorker() as unknown as Worker));
    host.destroy();
    await expect(host.call("late")).rejects.toThrow(/destroyed/);
    expect(started).toBe(0);
  });

  it("without a timeout, waits", async () => {
    let worker: ReturnType<typeof fakeWorker> | null = null;
    const host = createWorkerHost<string, string>(() => (worker = fakeWorker()) as unknown as Worker);
    let settled = false;
    const done = () => (settled = true);
    void host.call("slow").then(done, done);
    await new Promise((r) => setTimeout(r, 60));
    expect(settled).toBe(false);
    expect(worker!.terminated).toBe(false);
    host.destroy();
  });
});

describe("serve", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  interface Said {
    type?: string;
    message?: string;
    ok?: boolean;
    value?: string;
    error?: string;
    fatal?: boolean;
  }

  /** What a worker whose module `load` loads says by itself, then to one request. */
  async function sayings(load: () => Promise<unknown>, handle: () => Promise<{ value: string }>) {
    const scope = {
      onmessage: null as ((e: MessageEvent) => void) | null,
      posted: [] as Said[],
      postMessage(message: Said) {
        scope.posted.push(message);
      },
    };
    vi.stubGlobal("self", scope);
    serve<string, string>(load, handle);
    await vi.waitFor(() => expect(scope.posted).toHaveLength(1));
    scope.onmessage?.({ data: { id: 1, request: "x" } } as MessageEvent);
    await vi.waitFor(() => expect(scope.posted).toHaveLength(2));
    return scope.posted as [Said, Said];
  }

  /** What `serve` posts for one request that `handle` fails with `error`. */
  const replyTo = async (error: unknown) => (await sayings(async () => {}, () => Promise.reject(error)))[1];

  it("loads the module unasked, and says when it is there", async () => {
    const [first, reply] = await sayings(async () => {}, async () => ({ value: "y" }));
    expect(first).toEqual({ type: "loaded" });
    expect(reply).toEqual({ id: 1, ok: true, value: "y" });
  });

  it("says that the module cannot be had, and fails the requests with why", async () => {
    const handle = vi.fn();
    const [first, reply] = await sayings(() => Promise.reject(new Error("no module")), handle);
    expect(first).toEqual({ type: "unavailable", message: "Error: no module" });
    expect(reply).toEqual({ id: 1, ok: false, error: "no module", fatal: false });
    expect(handle).not.toHaveBeenCalled();
  });

  it("reports a trap and an exhausted stack as fatal, so the worker is replaced", async () => {
    expect((await replyTo(new WebAssembly.RuntimeError("unreachable"))).fatal).toBe(true);
    expect((await replyTo(new RangeError("Maximum call stack size exceeded"))).fatal).toBe(true);
    expect((await replyTo(new Error("not a drawing"))).fatal).toBe(false);
  });
});
