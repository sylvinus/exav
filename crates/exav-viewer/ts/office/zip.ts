/**
 * What the Office page needs to know of a package's ZIP, read by exav-unpack's
 * ZIP reader (exav_viewer_sniff.wasm, in a worker): how large its members are
 * once inflated. Nothing is inflated, and only the end of the file is copied
 * to the reader.
 */
import { FIRST_TAIL, readFromTail } from "../core/zip-tail.js";
import { type Converter, openTailReader, type TailReader } from "./zip-engine.js";

export interface ZipDirectory {
  /** Each member's uncompressed size, by name. */
  members: Map<string, number>;
}

/**
 * The central directory of `bytes`, or `null` for what the reader does not
 * open as a ZIP. Rejects when the reader fails (its module trapped, or it did
 * not answer): the next file has a reader of its own. `signal` (the
 * session's) stops it at once.
 */
export async function zipDirectory(bytes: Uint8Array, signal?: AbortSignal): Promise<ZipDirectory | null> {
  return withReader(signal, (reader) => directoryOf(reader, bytes));
}

/** Runs `use` on a reader of this one file, closed when it is done or `signal` aborts. */
async function withReader<T>(signal: AbortSignal | undefined, use: (reader: TailReader) => Promise<T>): Promise<T> {
  const reader = openTailReader();
  const stop = () => reader.close();
  signal?.addEventListener("abort", stop, { once: true });
  try {
    return await use(reader);
  } finally {
    signal?.removeEventListener("abort", stop);
    reader.close();
  }
}

async function directoryOf(reader: TailReader, bytes: Uint8Array): Promise<ZipDirectory | null> {
  return readFromTail<ZipDirectory | null>(
    FIRST_TAIL,
    async (length) => ({ bytes: bytes.subarray(Math.max(0, bytes.length - length)), size: bytes.length }),
    async ({ bytes: tail, size }) => {
      const read = await reader.read(tail, size);
      if (read.found) {
        const members = new Map<string, number>();
        read.names.forEach((name, i) => members.set(name, read.sizes[i]!));
        return { done: true, value: { members } };
      }
      return read.needs < 0 ? { done: true, value: null } : { done: false, needs: read.needs };
    },
  );
}

/** Whether `bytes` start as a ZIP does. */
export const isZip = (bytes: Uint8Array) => bytes[0] === 0x50 && bytes[1] === 0x4b;

/** Whether `bytes` start as a compound file does. */
export const isCompound = (bytes: Uint8Array) => bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0;

/** What the reader is given of a file that is not a compound file: what its rules look at, the most of which is the 16 KiB of a MIME message (`HEAD` of exav-render). */
const HEAD = 16384;

/** What a compound file is to each converter when the reader could not take it: the format its name chose. */
const COMPOUND: Record<Converter, string> = { sheets: "xls", slides: "ppt", docs: "doc" };

/**
 * What `bytes` are to `converter`, told by exav-render's `detect` of it
 * (`officeFormat` of exav_viewer_sniff.wasm) from the container (a compound
 * file by the streams of its directory, a ZIP by the members of its
 * directory, PowerPoint 2 to 4 by its start) and the start of the file: the
 * id of the format the converter reads it as, `xlsx`, `pptx` or `docx` for a
 * package shown as it is, `null` for neither or when the reader fails on it,
 * unless `signal` aborted. A compound file the reader could not take (one
 * past its memory) is read as the converter its name chose.
 */
export async function officeFormat(converter: Converter, bytes: Uint8Array, signal?: AbortSignal): Promise<string | null> {
  try {
    return await withReader(signal, async (reader) => {
      const names = isZip(bytes) ? [...((await directoryOf(reader, bytes).catch(() => null))?.members.keys() ?? [])] : [];
      // A compound file's directory can be anywhere in it.
      return (await reader.format(converter, isCompound(bytes) ? bytes : bytes.subarray(0, HEAD), names)) || null;
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    return isCompound(bytes) ? COMPOUND[converter] : null;
  }
}
