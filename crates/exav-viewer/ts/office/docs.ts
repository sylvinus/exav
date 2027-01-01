/**
 * DOC, ODT, FODT, RTF, Word 2003 XML and Pages converted to DOCX by
 * exav-render's `docs` (exav_viewer_docs.wasm), in a worker of its own for this
 * one file, terminated when it is done: a wasm instance's memory never
 * shrinks.
 */
import { createWorkerHost, type WorkerHost } from "../core/worker-host.js";
import { officeFormat } from "./zip.js";

/** What the converter reads. */
export type DocFormat = "doc" | "odt" | "fodt" | "rtf" | "wml2003" | "pages" | "html";

export interface DocRequest {
  bytes: ArrayBuffer;
  format: DocFormat;
  maxParagraphs: number;
  maxMemory: number;
}

export interface DocResult {
  docx: ArrayBuffer;
  paragraphs: number;
  warnings: string;
}

/** Why a conversion failed: the converter's error kinds, a timeout, or a crash of its module. */
export type DocErrorKind = "not-format" | "encrypted" | "unsupported" | "too-large" | "malformed" | "timeout" | "crashed";

const KINDS: readonly string[] = ["not-format", "encrypted", "unsupported", "too-large", "malformed"];

/** A document exav-render's `docs` recognised and could not convert. */
export class DocConversionError extends Error {
  readonly kind: DocErrorKind;
  constructor(
    readonly format: DocFormat,
    cause: unknown,
  ) {
    const reason = cause instanceof Error ? cause.message : String(cause);
    const kind: DocErrorKind = KINDS.includes(reason) ? (reason as DocErrorKind) : /^no answer within/.test(reason) ? "timeout" : "crashed";
    super(`the ${format} file could not be converted: ${kind}`, { cause });
    this.name = "DocConversionError";
    this.kind = kind;
  }
}

/** Paragraphs and memory a conversion may take: the converter's defaults. */
export const DOC_LIMITS = { maxParagraphs: 5_000_000, maxMemory: 1 << 30 };

/** The module may grow to 2 GiB; the converter's own count leaves room for the file and the output. */
const MAX_MEMORY = 1.5 * 2 ** 30;

/**
 * What the bytes are: a document the converter reads, a DOCX shown as it is,
 * or `null` for anything else (the external converter gets those). Told by
 * exav-render's `docs::detect`, in the sniff module.
 */
export async function sniffDocs(bytes: Uint8Array, signal?: AbortSignal): Promise<DocFormat | "docx" | null> {
  return (await officeFormat("docs", bytes, signal)) as DocFormat | "docx" | null;
}

export const docsWorker = (): Worker => new Worker(new URL("./docs.worker.js", import.meta.url), { type: "module" });

/** Converts in a worker; `signal` (the session's) stops it at once. */
export async function convertDocs(
  bytes: Uint8Array,
  format: DocFormat,
  options: { signal?: AbortSignal; timeoutMs?: number; maxMemory?: number } = {},
): Promise<DocResult> {
  const host: WorkerHost<DocRequest, DocResult> = createWorkerHost(docsWorker);
  const stop = () => host.destroy();
  options.signal?.addEventListener("abort", stop, { once: true });
  try {
    // A copy: the caller keeps its bytes, for the external converter should this fail.
    const copy = bytes.slice().buffer as ArrayBuffer;
    const maxMemory = Math.min(options.maxMemory ?? DOC_LIMITS.maxMemory, MAX_MEMORY);
    return await host.call({ bytes: copy, format, maxParagraphs: DOC_LIMITS.maxParagraphs, maxMemory }, [copy], options.timeoutMs ?? 120_000);
  } finally {
    options.signal?.removeEventListener("abort", stop);
    host.destroy();
  }
}
