/**
 * PPT, ODP, FODP and Keynote converted to PPTX by exav-render's `slides`
 * (exav_viewer_slides.wasm), and OpenDocument drawings (ODG, OTG, FODG), a
 * page to a slide, in a worker of its own for this one file, terminated when
 * it is done: a wasm instance's memory never shrinks.
 */
import { createWorkerHost, type WorkerHost } from "../core/worker-host.js";
import { officeFormat } from "./zip.js";

/** What the converter reads. */
export type SlideFormat = "ppt" | "odp" | "fodp" | "key" | "odg" | "fodg" | "vsdx";

export interface SlideRequest {
  bytes: ArrayBuffer;
  format: SlideFormat;
  maxShapes: number;
  maxMemory: number;
}

export interface SlideResult {
  pptx: ArrayBuffer;
  slides: number;
  warnings: string;
}

/** Why a conversion failed: the converter's error kinds, a timeout, or a crash of its module. */
export type SlideErrorKind = "not-format" | "encrypted" | "unsupported" | "too-large" | "malformed" | "timeout" | "crashed";

const KINDS: readonly string[] = ["not-format", "encrypted", "unsupported", "too-large", "malformed"];

/** A presentation or drawing exav-render's `slides` recognised and could not convert. */
export class SlideConversionError extends Error {
  readonly kind: SlideErrorKind;
  constructor(
    readonly format: SlideFormat,
    cause: unknown,
  ) {
    const reason = cause instanceof Error ? cause.message : String(cause);
    const kind: SlideErrorKind = KINDS.includes(reason) ? (reason as SlideErrorKind) : /^no answer within/.test(reason) ? "timeout" : "crashed";
    super(`the ${format} file could not be converted: ${kind}`, { cause });
    this.name = "SlideConversionError";
    this.kind = kind;
  }
}

/** Shapes and memory a conversion may take: the converter's defaults. */
export const SLIDE_LIMITS = { maxShapes: 1_000_000, maxMemory: 1 << 30 };

/** The module may grow to 2 GiB; the converter's own count leaves room for the file and the output. */
const MAX_MEMORY = 1.5 * 2 ** 30;

/**
 * What the bytes are: a presentation the converter reads (or reports as one
 * it does not), a PPTX shown as it is, or `null` for anything else.
 *
 * Every version is recognised: PowerPoint 2 to 4 (a file starting with
 * 0xED 0xDE 0xAD 0x0B, or its Macintosh form, big endian, possibly as
 * BinHex text, or a compound file with a "PP40" stream), PowerPoint 95 and
 * 97 to 2003 (a "PowerPoint Document" stream), ODP, OTP and FODP, and
 * Keynote 1 to 6 (its XML or its IWA archives in a ZIP). Told by
 * exav-render's `slides::detect`, in the sniff module.
 */
export async function sniffSlides(bytes: Uint8Array, signal?: AbortSignal): Promise<SlideFormat | "pptx" | null> {
  return (await officeFormat("slides", bytes, signal)) as SlideFormat | "pptx" | null;
}

export const slidesWorker = (): Worker => new Worker(new URL("./slides.worker.js", import.meta.url), { type: "module" });

/** Converts in a worker; `signal` (the session's) stops it at once. */
export async function convertSlides(
  bytes: Uint8Array,
  format: SlideFormat,
  options: { signal?: AbortSignal; timeoutMs?: number; maxMemory?: number } = {},
): Promise<SlideResult> {
  const host: WorkerHost<SlideRequest, SlideResult> = createWorkerHost(slidesWorker);
  const stop = () => host.destroy();
  options.signal?.addEventListener("abort", stop, { once: true });
  try {
    // A copy: the caller keeps its bytes, for the external converter should this fail.
    const copy = bytes.slice().buffer as ArrayBuffer;
    const maxMemory = Math.min(options.maxMemory ?? SLIDE_LIMITS.maxMemory, MAX_MEMORY);
    return await host.call({ bytes: copy, format, maxShapes: SLIDE_LIMITS.maxShapes, maxMemory }, [copy], options.timeoutMs ?? 120_000);
  } finally {
    options.signal?.removeEventListener("abort", stop);
    host.destroy();
  }
}
