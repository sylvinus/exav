import type { ByteRanges } from "../core/types.js";
import type { RangedReply, RangedRequest } from "./ranged-protocol.js";

/** An operation, before it is numbered. */
type Operation = RangedRequest extends infer R ? (R extends { id: number } ? Omit<R, "id"> : never) : never;

export interface RangedEntry {
  name: string;
  bytes: Uint8Array;
  encrypted: boolean;
  unsupported: string;
}

/** What the renderer uses of an archive: @exav/unpack-wasm's `Archive` has it too. */
export interface RangedArchive {
  list(): Promise<{ index: number; name: string; uncompressedSize: number; encrypted: boolean; synthetic: boolean }[]>;
  extract(index: number): Promise<RangedEntry>;
  close(): Promise<void>;
}

/** An operation that trapped the worker's module. */
class Trapped extends Error {}

/** One worker, with the archive open in it. */
interface Live {
  call<T>(request: Operation): Promise<T>;
  stop(reason: string): void;
}

export const rangesWorker = (): Worker => new Worker(new URL("./ranges.worker.js", import.meta.url), { type: "module" });

/**
 * Opens a ZIP read by ranges in a worker of its own, which asks for the
 * bytes it needs. `signal` stops the reads and the worker.
 *
 * A worker whose module traps is stopped, and the operation that trapped it
 * fails. The next one opens the archive in a new worker, with what is left of
 * the extraction budget. A trap while opening it again fails the archive.
 */
export async function openRanged(ranges: ByteRanges, limits: Record<string, number>, signal: AbortSignal): Promise<RangedArchive> {
  let live = null as Live | null;
  /** Bytes extracted by all the workers: what `maxExtractedBytes` bounds. */
  let extracted = 0;
  let closed = false;
  /** Why the archive cannot be opened again. */
  let failed: Error | null = null;

  const start = (): Live => {
    const worker = rangesWorker();
    let next = 1;
    const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
    const own: Live = {
      call: <T>(request: Operation): Promise<T> =>
        signal.aborted
          ? Promise.reject(new DOMException("aborted", "AbortError"))
          : new Promise<T>((resolve, reject) => {
              const id = next++;
              pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
              worker.postMessage({ ...request, id } as RangedRequest);
            }),
      stop(reason) {
        if (live === own) live = null;
        worker.terminate();
        for (const p of pending.values()) p.reject(new Error(reason));
        pending.clear();
      },
    };
    worker.onerror = (e) => own.stop(e.message || "the archive worker stopped");
    worker.onmessage = (e: MessageEvent<RangedReply>) => {
      const m = e.data;
      if ("need" in m) {
        ranges.read(m.offset, m.length, signal).then(
          (bytes) => {
            const copy = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength ? bytes : bytes.slice();
            const buffer = copy.buffer as ArrayBuffer;
            worker.postMessage({ need: m.need, bytes: buffer } satisfies RangedRequest, [buffer]);
          },
          (error) => worker.postMessage({ need: m.need, error: String((error as Error)?.message ?? error) } satisfies RangedRequest),
        );
        return;
      }
      const p = pending.get(m.id);
      pending.delete(m.id);
      if (!p) return;
      if (m.ok) p.resolve(m.value);
      else if (m.trapped) {
        p.reject(new Trapped(m.error));
        own.stop(m.error);
      } else p.reject(new Error(m.error));
    };
    live = own;
    return own;
  };
  signal.addEventListener("abort", () => live?.stop("aborted"), { once: true });

  const open = async (): Promise<Live> => {
    const worker = start();
    await worker.call({ op: "open", size: ranges.size, limits, extracted });
    return worker;
  };

  /** A new worker in place of a trapped one, listed as the first was. */
  const reopen = async (): Promise<Live> => {
    try {
      const worker = await open();
      await worker.call({ op: "list" });
      return worker;
    } catch (error) {
      if (error instanceof Trapped) failed = error;
      live?.stop("closed");
      throw error;
    }
  };

  // One operation at a time, so that a trap fails the operation that caused it
  // and none waiting behind it.
  let queue: Promise<unknown> = Promise.resolve();
  const queued = <T>(run: () => Promise<T>): Promise<T> => {
    const result = queue.then(run);
    queue = result.catch(() => undefined);
    return result;
  };
  const call = <T>(request: Operation): Promise<T> =>
    queued(async () => {
      if (signal.aborted) throw new DOMException("aborted", "AbortError");
      if (closed) throw new Error("the archive is closed");
      if (failed) throw failed;
      const value = await (live ?? (await reopen())).call<T>(request);
      // Counted before the next operation may replace the worker.
      if (request.op === "extract") extracted += (value as RangedEntry).bytes.length;
      return value;
    });

  try {
    await open();
  } catch (error) {
    live?.stop("closed");
    throw error;
  }
  return {
    list: () => call({ op: "list" }),
    extract: (index) => call({ op: "extract", index }),
    close: () =>
      queued(async () => {
        closed = true;
        await live?.call({ op: "close" }).catch(() => undefined);
        live?.stop("closed");
      }),
  };
}
