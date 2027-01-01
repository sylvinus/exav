import { createWorkerHost } from "../core/worker-host.js";
import type { DicomFrame, DicomInfo, DicomLimits } from "./types.js";

export type Request =
  | { op: "open"; bytes: Uint8Array; limits: DicomLimits }
  | { op: "render"; index: number; center?: number; window?: number }
  | { op: "document" };

export type Reply = { json: string } | DicomFrame | { document: Uint8Array | null };

/** What a worker says when the one that read the file is gone. */
export const CLOSED = "closed:";

export interface DicomEngine {
  info: DicomInfo;
  /** `window` undefined: the file's own. */
  render(index: number, window?: { center: number; window: number }): Promise<DicomFrame>;
  document(): Promise<Uint8Array | null>;
  destroy(): void;
}

export const dicomWorker = (): Worker => new Worker(new URL("./dicom.worker.js", import.meta.url), { type: "module" });

/**
 * The DICOM reader (`exav_viewer_dicom.wasm`) in a worker of its own for one
 * file, which keeps the file read. A worker that traps or runs out of time is
 * replaced, and the file read again for the next request. `timeoutMs` 0: no
 * deadline.
 */
export async function openDicom(blob: Blob, limits: DicomLimits, timeoutMs: number, signal: AbortSignal): Promise<DicomEngine> {
  const host = createWorkerHost<Request, Reply>(dicomWorker);
  const stop = () => host.destroy();
  signal.addEventListener("abort", stop, { once: true });
  const readFile = async () => {
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const reply = await host.call({ op: "open", bytes, limits }, [bytes.buffer], timeoutMs);
    return JSON.parse((reply as { json: string }).json) as DicomInfo;
  };
  const call = async (request: Request): Promise<Reply> => {
    try {
      return await host.call(request, [], timeoutMs);
    } catch (error) {
      if (!(error instanceof Error && error.message === CLOSED)) throw error;
      await readFile();
      return host.call(request, [], timeoutMs);
    }
  };
  const destroy = () => {
    signal.removeEventListener("abort", stop);
    host.destroy();
  };
  try {
    const info = await readFile();
    return {
      info,
      render: async (index, window) => (await call({ op: "render", index, center: window?.center, window: window?.window })) as DicomFrame,
      document: async () => ((await call({ op: "document" })) as { document: Uint8Array | null }).document,
      destroy,
    };
  } catch (error) {
    destroy();
    throw error;
  }
}
