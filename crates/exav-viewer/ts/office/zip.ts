/**
 * What the Office page needs to know of a DOCX or a PPTX's ZIP, read by
 * exav-unpack's ZIP reader (exav_viewer_sniff.wasm, in a worker): where the
 * archive ends, and how large its members are once inflated. Nothing is
 * inflated, and only the end of the file is copied to the reader.
 */
import { FIRST_TAIL, readFromTail } from "../core/zip-tail.js";
import { type Converter, openTailReader, type TailReader } from "./zip-engine.js";

export interface ZipDirectory {
  /** Each member's uncompressed size, by name. */
  members: Map<string, number>;
  /** Where the archive ends, comment included, when the reader is sure of it. */
  end: number | null;
}

/** What the reader made of a ZIP's end. */
export interface ZipRead {
  /** The central directory, or null. */
  directory: ZipDirectory | null;
  /**
   * The reader finds no ZIP directory in the file: no end record, or none that
   * leads to one. False when it found one, and when it could not tell (a
   * directory further back than it is asked for).
   */
  absent: boolean;
}

/** The file has the signature of a ZIP and no directory the reader can open. */
export class DamagedPackage extends Error {
  constructor() {
    super("the ZIP has no central directory that can be read");
    this.name = "DamagedPackage";
  }
}

/**
 * What the reader makes of `bytes`'s end. Rejects when the reader fails (its
 * module trapped, or it did not answer): the next file has a reader of its
 * own. `signal` (the session's) stops it at once.
 */
export async function readZip(bytes: Uint8Array, signal?: AbortSignal): Promise<ZipRead> {
  return withReader(signal, (reader) => directoryOf(reader, bytes));
}

/**
 * The central directory of `bytes`, or `null` for what the reader does not
 * open as a ZIP; rejects as `readZip` does.
 */
export async function zipDirectory(bytes: Uint8Array, signal?: AbortSignal): Promise<ZipDirectory | null> {
  return (await readZip(bytes, signal)).directory;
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

async function directoryOf(reader: TailReader, bytes: Uint8Array): Promise<ZipRead> {
  const read = await readFromTail<ZipRead>(
    FIRST_TAIL,
    async (length) => ({ bytes: bytes.subarray(Math.max(0, bytes.length - length)), size: bytes.length }),
    async ({ bytes: tail, size }) => {
      const read = await reader.read(tail, size);
      if (read.found) {
        const members = new Map<string, number>();
        read.names.forEach((name, i) => members.set(name, read.sizes[i]!));
        return { done: true, value: { directory: { members, end: read.end < 0 ? null : read.end }, absent: false } };
      }
      return read.needs < 0 ? { done: true, value: { directory: null, absent: true } } : { done: false, needs: read.needs };
    },
  );
  // Where the reader gave up (a directory too far back to be asked for) it did not find the file damaged.
  return read ?? { directory: null, absent: false };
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
      const names = isZip(bytes) ? [...((await directoryOf(reader, bytes).catch(() => null))?.directory?.members.keys() ?? [])] : [];
      // A compound file's directory can be anywhere in it.
      return (await reader.format(converter, isCompound(bytes) ? bytes : bytes.subarray(0, HEAD), names)) || null;
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    return isCompound(bytes) ? COMPOUND[converter] : null;
  }
}

/**
 * `bytes` without what follows the end of its ZIP. Some files come with
 * bytes after the end record (a newline a tool appended, say); `unzip` and
 * most libraries read them, the Office engines' strict check refuses them
 * ("ZIP central directory preflight failed"). Only an end the reader is sure
 * of is trimmed; anything else is returned as it came, for the engine to
 * judge.
 */
export function trimZipTail(bytes: Uint8Array, directory: ZipDirectory | null): Uint8Array {
  const end = directory?.end;
  return end == null || end >= bytes.length ? bytes : bytes.subarray(0, end);
}
