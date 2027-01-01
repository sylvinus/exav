/**
 * Bounds on what an archive may cost to open and extract. A key left out (or
 * `undefined` or `null`) keeps the browser default, and `Infinity` lifts the
 * limit. A negative number, a fraction, `NaN`, a value of another type or a key
 * not listed here makes the call fail with an error that names it.
 */
export interface Limits {
  /** Total decompressed bytes across the whole archive. */
  maxExtractedBytes?: number;
  /** The most bytes any single buffered object may hold at once. */
  maxBufferBytes?: number;
  /** Cumulative bytes fed to the matching core across the whole archive. */
  maxScannedBytes?: number;
  /**
   * Bytes of holes (the unwritten stretches of a sparse file in a disk image)
   * handed over as zeros across the whole archive. They count here instead of
   * in `maxScannedBytes`.
   */
  maxHoleBytes?: number;
  /** Number of members. */
  maxMembers?: number;
  /** How deep an archive inside an archive may nest. Not `Infinity`: depth costs stack. */
  maxRecursion?: number;
  /**
   * Formats that may be opened, named as `detectFormat` reports them. Anything
   * absent is refused rather than extracted. An unknown name is ignored, so a
   * page pinned to an older build does not fail for naming a format it lacks.
   */
  allowedFormats?: string[];
}

/** One member's metadata, without its contents. */
export interface MemberInfo {
  name: string;
  index: number;
  compressedSize: number;
  /** As the archive declares it; -1 where it declares none (a gzip or xz stream). */
  uncompressedSize: number;
  encrypted: boolean;
  /**
   * True for the one member of a single-stream format (gzip, bzip2, xz, zstd,
   * lzip, lzma, lz4, compress, CryptFF). The format stores no name for it:
   * `name` is the library's (`gzip-content`), and a caller shows the name of
   * the file it opened instead.
   */
  synthetic: boolean;
  /** On the last entry of a list a limit cut short: the limit. That entry is no member. */
  unsupported?: string;
}

/** One extracted member. */
export interface Entry {
  name: string;
  /** The member's contents. */
  bytes: Uint8Array;
  /** The same contents as a stream. A fresh stream on every access. */
  readonly data: ReadableStream<Uint8Array>;
  encrypted: boolean;
  /**
   * Empty when the member decoded. Otherwise why it did not: unsupported
   * compression, a missing password, a limit reached. The member is still
   * reported: a container whose contents could not be read is not an empty
   * container.
   */
  unsupported: string;
}

/**
 * A caller-supplied source over bytes the caller owns, read in-process with no
 * Worker. `read` is SYNCHRONOUS (it returns bytes, not a Promise of them)
 * because the archive readers beneath it are `Read + Seek`.
 */
export interface SyncReader {
  read(offset: number, length: number): Uint8Array;
  size: number;
}

export interface OpenOptions {
  /**
   * A Worker to use instead of one created here, for bundlers that cannot
   * resolve `new URL("./worker.js", import.meta.url)`.
   */
  worker?: Worker;
}

/**
 * An open archive.
 *
 * A `File` is read a piece at a time inside a Worker and never held whole; a
 * `Uint8Array` is read in-process, since it is already in memory.
 *
 * Once the module in the page has trapped it is not called again: bytes go to a
 * Worker, as a copy; a `SyncReader` is refused; archives opened in the page
 * reject and must be reopened; the synchronous functions below throw.
 */
export class Archive {
  static open(
    source: Blob | File | Uint8Array | ArrayBuffer | SyncReader,
    limits?: Limits,
    options?: OpenOptions,
  ): Promise<Archive>;
  /** The detected format's name. Known since `open`. */
  format(): string;
  /**
   * Every member's metadata, decoding nothing it can avoid: where the archive
   * carries an index (a ZIP's central directory, a tar's headers) nothing is
   * extracted. A format read whole (ARJ) is decoded to be listed.
   */
  list(passwords?: string[]): Promise<MemberInfo[]>;
  /** Extract one member by index. The archive is walked up to it. */
  extract(index: number, passwords?: string[]): Promise<Entry>;
  /**
   * Extract every member, under one budget for the whole archive. Where a limit
   * stops the walk, the last entry says so rather than the list simply ending.
   */
  extractAll(passwords?: string[]): Promise<Entry[]>;
  /** Release the archive and the reader behind it. Safe to call twice. */
  close(): Promise<void>;
}

/** Extract every member from bytes already in memory. */
export function unpack(
  data: Uint8Array | ArrayBuffer,
  passwords?: string[],
  limits?: Limits,
): Promise<Entry[]>;

/** The archive/container format these magic bytes name, if any. */
export function detectFormat(data: Uint8Array): string | undefined;

/**
 * A ZIP's central directory, read from the last bytes (`tail`) of a
 * `size`-byte file: where its members' local headers are, or the offset from
 * which more bytes are needed; `undefined` for what the ZIP reader does not
 * open. Builds with the `zip` feature.
 */
export function zipTail(tail: Uint8Array, size: number): { headers: number[] } | { needs: number } | undefined;

/** Rejoin the multi-volume archives among a group of files. */
export function joinVolumes(
  files: { name: string; data: Uint8Array }[],
): { name: string; data: Uint8Array; parts: string[]; incomplete: string | null }[];

/** Whether a filename marks one part of a byte-split archive (`big.7z.001`). */
export function isVolumePart(name: string): boolean;

/**
 * The volumes of the set `name` belongs to among `names`, the file names of one
 * directory: in volume order, by scheme ("split" `big.7z.001`, "rar" `x.part1.rar`
 * or `x.rar` with `x.r00`, "zip" `x.z01` to `x.zip`), and whether every volume is
 * there. `null` for a name that is not one of two or more volumes. Names only.
 */
export function volumeSet(
  name: string,
  names: string[],
): { parts: string[]; scheme: "split" | "rar" | "zip"; complete: boolean } | null;

/**
 * A complete set's volumes, in volume order, as the one archive they make, for
 * `Archive.open`. RAR and ZIP volumes are joined by their decoders, not by
 * concatenation.
 */
export function joinSet(scheme: "split" | "rar" | "zip", parts: Uint8Array[]): Uint8Array;

/** Instantiate the wasm module. Memoised; awaited internally by every call. */
export default function init(module_or_path?: unknown): Promise<unknown>;
