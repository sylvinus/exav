/**
 * The font files exav's engine draws with in place of those a PDF does not
 * hold: the package's Latin ones (`assets/fonts`) and, when the host serves
 * them, those of `@exav/fonts` and `@exav/fonts-cjk`. A file is fetched once,
 * when a page lacks a character; one that cannot be had is empty, and the
 * engine tries the next. The predefined CMaps go the same way, when a page
 * names one.
 */
import { FONT_FILES } from "../../cad/renderer/fonts.js";
import { timeLimit } from "../../core/time-limit.js";
import { STANDARD_FONTS } from "./standard-fonts.js";

/** The file of the predefined CJK CMaps, by the name the module asks for it. */
export const CMAPS = "cmaps.brotli";
/** Of `crates/exav-render-pdf/src/hayro/cmap/assets/cmaps.brotli`, which the build copies to `wasm/`. */
export const CMAPS_SHA256 = "ddf37af521d904d5646c2fc37b2b7e912dc1b56f0d210190b61f598154758e46";

export interface PdfFonts {
  /**
   * The folder of `@exav/fonts` (Calibri's and Cambria's widths, other
   * scripts, symbols, emoji) or of `@exav/fonts-cjk` (Chinese, Japanese,
   * Korean) as the host serves it, relative to the page, or a list of such
   * folders. The `fonts.json` of each is read when a page first lacks a
   * character, and says which files it has: a file is asked of the first
   * folder that lists it, and of no other.
   */
  url?: string | readonly string[];
  /**
   * Another copy of the package's Latin fonts (`assets/fonts`), under their file
   * names, with `cmaps.brotli` and the `Foxit*.pfb` files (`wasm/`) beside them.
   */
  latinUrl?: string;
  /**
   * How long one file may take to come, in milliseconds, before the page is
   * left without it and a warning says so. Default 30,000; 0: no time limit.
   */
  timeoutMs?: number;
}

/** Under the rasteriser's time limit for a call: a page whose font never comes is still drawn. */
const FONT_TIMEOUT_MS = 30_000;

export interface FontStore {
  /** The index of the Latin files, as the module reads it. */
  latin: Uint8Array;
  hasPackage: boolean;
  /** The indexes of the packages as one, without those that cannot be had; null when none can. */
  index(): Promise<Uint8Array | null>;
  /** A file of either index, [`CMAPS`] or one of [`STANDARD_FONTS`]; empty when it cannot be had. */
  file(name: string): Promise<Uint8Array>;
}

const FAMILY = { sans: "Arimo", serif: "Tinos", mono: "Cousine" } as const;

/** A file of the folder itself: nothing that leads elsewhere. */
const PLAIN = /^\w[\w.+ -]*$/;

const folder = (url: string) => new URL(url.endsWith("/") ? url : `${url}/`, globalThis.location?.href);

async function sha256(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

const latin = new Map(FONT_FILES.map((f) => [f.file, f]));

/** Where a Latin or standard font or the CMaps are read from, or undefined for another name. */
function packagedUrl(name: string, latinUrl: string | undefined): string | undefined {
  const own =
    name === CMAPS ? new URL("../../../wasm/cmaps.brotli", import.meta.url).href : (STANDARD_FONTS.get(name) ?? latin.get(name)?.url);
  if (own === undefined) return undefined;
  return latinUrl === undefined ? own : new URL(name, folder(latinUrl)).href;
}

/** The folders `url` names, each once. */
const packages = ({ url = [] }: PdfFonts): string[] => [...new Set(typeof url === "string" ? [url] : url)];

const indexOf = (url: string) => new URL("fonts.json", folder(url)).href;

/** The index of each font package that `options` names. */
export const indexUrls = (options: PdfFonts = {}): string[] => packages(options).map(indexOf);

/** Every file that comes with the package: the Latin and standard fonts and the CMaps. */
export function packagedUrls(options: PdfFonts = {}): string[] {
  return [...latin.keys(), ...STANDARD_FONTS.keys(), CMAPS].map((name) => packagedUrl(name, options.latinUrl)!);
}

export function createFontStore(options: PdfFonts = {}, fetcher: typeof fetch = (input, init) => fetch(input, init)): FontStore {
  const folders = packages(options);
  /** The files of the packages: the folder that has each, and its hash. */
  const listed = new Map<string, { from: string; sha256: string | undefined }>();
  const files = new Map<string, Promise<Uint8Array>>();
  let index: Promise<Uint8Array | null> | undefined;

  const timeoutMs = options.timeoutMs ?? FONT_TIMEOUT_MS;
  const bytesAt = async (url: string): Promise<Uint8Array> => {
    const late = new AbortController();
    const stopTimer = timeLimit(timeoutMs, () => late.abort(new Error(`no answer within ${timeoutMs} ms for ${url}`)));
    try {
      const response = await fetcher(url, { signal: late.signal });
      if (!response.ok) throw new Error(`${response.status} for ${url}`);
      return new Uint8Array(await response.arrayBuffer());
    } finally {
      stopTimer();
    }
  };

  const readIndex = async (from: string) => {
    try {
      const json = JSON.parse(new TextDecoder().decode(await bytesAt(indexOf(from)))) as unknown;
      const list = Array.isArray(json) ? json : (json as { fonts?: unknown } | null)?.fonts;
      const fonts = (Array.isArray(list) ? list : []).filter((f: unknown): f is { file: string; sha256?: unknown } => {
        const file = (f as { file?: unknown } | null)?.file;
        return typeof file === "string" && PLAIN.test(file) && !latin.has(file) && !STANDARD_FONTS.has(file) && file !== CMAPS;
      });
      if (!fonts.length) throw new Error("fonts.json lists no font");
      return fonts;
    } catch (error) {
      console.warn(`pdf: the index of the fonts at ${from} could not be loaded`, error);
      return [];
    }
  };

  const readIndexes = async (): Promise<Uint8Array | null> => {
    const lists = await Promise.all(folders.map(readIndex));
    const fonts = lists.flatMap((list, i) => {
      const from = folders[i]!;
      const own = list.filter((f) => (listed.get(f.file)?.from ?? from) === from);
      for (const f of own) listed.set(f.file, { from, sha256: typeof f.sha256 === "string" ? f.sha256.toLowerCase() : undefined });
      return own;
    });
    return fonts.length ? new TextEncoder().encode(JSON.stringify({ fonts })) : null;
  };

  const read = async (name: string): Promise<Uint8Array> => {
    try {
      const entry = listed.get(name);
      const url = packagedUrl(name, options.latinUrl) ?? (entry && new URL(name, folder(entry.from)).href);
      if (url === undefined) throw new Error("not a listed font");
      const bytes = await bytesAt(url);
      // Not to be had where the page is not a secure context.
      const expected = name === CMAPS ? CMAPS_SHA256 : entry?.sha256;
      if (expected !== undefined && globalThis.crypto?.subtle && (await sha256(bytes)) !== expected) throw new Error("its sha256 is not the index's");
      return bytes;
    } catch (error) {
      console.warn(`pdf: the font ${name} could not be loaded`, error);
      return new Uint8Array(0);
    }
  };

  return {
    latin: new TextEncoder().encode(
      JSON.stringify({
        fonts: FONT_FILES.map((f) => {
          const weight = f.weight.split(" ").map(Number);
          return { file: f.file, family: FAMILY[f.family], style: f.style, weight: weight.length > 1 ? weight : weight[0] };
        }),
      }),
    ),
    hasPackage: folders.length > 0,
    index() {
      return (index ??= readIndexes());
    },
    file(name) {
      let file = files.get(name);
      if (!file) files.set(name, (file = read(name)));
      return file;
    },
  };
}
