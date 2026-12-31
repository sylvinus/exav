/** `Viewer.prefetch`, in the page and in the frame: one way for a format to say what it fetches, one to fetch it. */
import { sniffWorker } from "./sniff-engine.js";
import type { BuiltinPlugin, FormatId, FormatPlugin } from "./types.js";
import type { WorkerReady } from "./worker-host.js";

/** What a format fetches once a file is opened, besides the chunk `FormatPlugin.load` imports. */
export interface Needs {
  /** What starts each worker: its script and its wasm module are fetched. */
  workers?: readonly (() => Worker)[];
  /** Chunks imported when a file is mounted. */
  chunks?: readonly (() => Promise<unknown>)[];
  /** Fonts and other files. */
  urls?: readonly string[];
}

/** Starts a worker and stops it once its module is there. Its address is not at hand: bundlers find it only inside `new Worker`. */
function fetchWorker(start: () => Worker): Promise<void> {
  return new Promise((resolve, reject) => {
    const worker = start();
    const end = (error?: Error) => {
      worker.terminate();
      if (error) reject(error);
      else resolve();
    };
    worker.onmessage = ({ data }: MessageEvent<WorkerReady>) => {
      if (data.type === "loaded") end();
      else if (data.type === "unavailable") end(new Error(data.message));
    };
    worker.onerror = (e) => end(new Error(e.message || "a worker did not load"));
  });
}

/** The `prefetch` of the built-in formats: loads the chunks and the workers, and gives the URLs left to fetch. */
export async function fetchNeeds({ workers = [], chunks = [], urls = [] }: Needs): Promise<readonly string[]> {
  // Where the engine cannot run, nothing of it is of use.
  if (workers.length && (typeof Worker === "undefined" || typeof WebAssembly === "undefined")) return [];
  await Promise.all(chunks.map((load) => load()));
  // One at a time: each compiles its module.
  for (const start of workers) await fetchWorker(start);
  return urls;
}

/** URLs fetched at a time. */
const BATCH = 6;

/** Fetches all it can of `urls`, then fails when some could not be had. */
async function fetchAll(urls: readonly string[]): Promise<void> {
  const failed: string[] = [];
  const one = async (url: string) => {
    const response = await fetch(url);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    await response.arrayBuffer();
  };
  for (let i = 0; i < urls.length; i += BATCH) {
    await Promise.all(urls.slice(i, i + BATCH).map((url) => one(url).catch(() => failed.push(url))));
  }
  if (failed.length) throw new Error(`not fetched: ${failed.join(", ")}`);
}

/** What `prefetchFormats` has already: format ids, and null for the detection. */
export type Prefetched = Set<FormatId | null>;

/**
 * Fetches what it takes to tell a file of the formats `ids` and to show it:
 * the detection's worker, each format's code and what its plugin lists, and
 * the same for the formats it is shown as. What fails is left out of `done`,
 * for the next call; false: something did.
 */
export async function prefetchFormats(
  plugins: readonly FormatPlugin<any>[],
  ids: readonly FormatId[],
  load: (plugin: FormatPlugin<any>) => Promise<unknown>,
  assetBase: string,
  done: Prefetched = new Set(),
): Promise<boolean> {
  const wanted: FormatPlugin<any>[] = [];
  const want = (id: FormatId) => {
    const plugin: (FormatPlugin<any> & Pick<BuiltinPlugin, "shownAs">) | undefined = plugins.find((p) => p.id === id);
    if (!plugin || wanted.includes(plugin)) return;
    wanted.push(plugin);
    plugin.shownAs?.forEach(want);
  };
  ids.forEach(want);
  if (!wanted.length) return true;

  let whole = true;
  const once = async (id: FormatId | null, fetching: () => Promise<unknown>) => {
    if (done.has(id)) return;
    done.add(id);
    try {
      await fetching();
    } catch (error) {
      console.warn(`viewer: ${id ?? "the detection"} was not prefetched whole`, error);
      done.delete(id);
      whole = false;
    }
  };
  await once(null, () => fetchNeeds({ workers: [sniffWorker] }));
  for (const plugin of wanted) {
    await once(plugin.id, async () => {
      await load(plugin);
      await fetchAll((await plugin.prefetch?.(assetBase)) ?? []);
    });
  }
  return whole;
}
