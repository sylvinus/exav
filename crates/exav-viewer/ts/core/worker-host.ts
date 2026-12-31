import { timeLimit } from "./time-limit.js";

/**
 * A worker hosting one of the WebAssembly modules, called request by request.
 *
 * `wasm32-unknown-unknown` aborts on a panic: the instance traps and every
 * later call into it fails. So a worker whose module traps is terminated, the
 * requests it had are rejected with the reason, and the next request starts
 * a fresh one.
 */
export interface WorkerHost<Req, Res> {
  /**
   * With `timeoutMs` (0: none), a request not answered in time terminates the
   * worker (a damaged file can keep a decoder busy long after anyone waits for
   * it) and is rejected; so are the others it had.
   */
  call(request: Req, transfer?: Transferable[], timeoutMs?: number): Promise<Res>;
  destroy(): void;
}

type Reply<Res> = { id: number; ok: true; value: Res } | { id: number; ok: false; error: string; fatal?: boolean };

export function createWorkerHost<Req, Res>(start: () => Worker): WorkerHost<Req, Res> {
  let worker: Worker | null = null;
  let destroyed = false;
  let next = 1;
  const pending = new Map<number, { resolve: (v: Res) => void; reject: (e: Error) => void }>();

  const stop = (reason: string) => {
    worker?.terminate();
    worker = null;
    for (const p of pending.values()) p.reject(new Error(reason));
    pending.clear();
  };

  const ensure = () => {
    if (worker) return worker;
    const w = start();
    w.onmessage = (e: MessageEvent<Reply<Res>>) => {
      const reply = e.data;
      const p = pending.get(reply.id);
      if (!p) return;
      pending.delete(reply.id);
      if (reply.ok) p.resolve(reply.value);
      else {
        p.reject(new Error(reply.error));
        if (reply.fatal) stop(reply.error);
      }
    };
    w.onerror = (e) => stop(e.message || "the engine stopped");
    worker = w;
    return w;
  };

  return {
    call(request, transfer = [], timeoutMs) {
      // A controller left over from a closed session must not start a
      // worker nothing will terminate.
      if (destroyed) return Promise.reject(new Error("destroyed"));
      return new Promise<Res>((resolve, reject) => {
        const id = next++;
        let settle = () => {};
        pending.set(id, {
          resolve: (v) => (settle(), resolve(v)),
          reject: (e) => (settle(), reject(e)),
        });
        settle = timeLimit(timeoutMs, () => {
          if (pending.has(id)) stop(`no answer within ${timeoutMs} ms`);
        });
        try {
          ensure().postMessage({ id, request }, transfer);
        } catch (error) {
          // Never sent: its deadline must not stop the worker of the others.
          pending.delete(id);
          settle();
          reject(error);
        }
      });
    },
    destroy: () => {
      destroyed = true;
      stop("destroyed");
    },
  };
}

/** What a worker says of its wasm module, unasked. */
export type WorkerReady = { type: "loaded" } | { type: "unavailable"; message: string };

/** In a worker: says when the module `loading` is there, which `prefetch` waits for (`fetchNeeds`). */
export function announce(loading: Promise<unknown>): void {
  const say = (message: WorkerReady) => (self as unknown as { postMessage(message: WorkerReady): void }).postMessage(message);
  loading.then(
    () => say({ type: "loaded" }),
    (error: unknown) => say({ type: "unavailable", message: String(error) }),
  );
}

/**
 * The worker side: answers each request with `handle`. A `WebAssembly.RuntimeError`
 * is a trap, after which the instance is unusable, and so is a `RangeError`, which
 * is how an exhausted stack surfaces: either is reported fatal, so the host
 * replaces the worker. `load` loads the module, as soon as the worker starts:
 * `handle` runs after it.
 */
export function serve<Req, Res>(load: () => Promise<unknown>, handle: (request: Req) => Promise<{ value: Res; transfer?: Transferable[] }>): void {
  const scope = self as unknown as {
    postMessage(message: unknown, transfer?: Transferable[]): void;
    onmessage: ((e: MessageEvent<{ id: number; request: Req }>) => void) | null;
  };
  const loading = load();
  announce(loading);
  let queue: Promise<void> = Promise.resolve();
  scope.onmessage = (e) => {
    const { id, request } = e.data;
    queue = queue.then(async () => {
      try {
        await loading;
        const { value, transfer } = await handle(request);
        scope.postMessage({ id, ok: true, value }, transfer ?? []);
      } catch (error) {
        const fatal =
          error instanceof RangeError || (typeof WebAssembly !== "undefined" && error instanceof WebAssembly.RuntimeError);
        scope.postMessage({ id, ok: false, error: error instanceof Error ? error.message : String(error), fatal });
      }
    });
  };
}
