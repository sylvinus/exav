/**
 * The font files exav's engine draws with in place of those a PDF does not
 * hold: the package's Latin ones (`assets/fonts`) and, when the host serves
 * it, those of `@exav/fonts`. A file is fetched once, when a page lacks a
 * character; one that cannot be had is empty, and the engine tries the next.
 * The predefined CMaps go the same way, when a page names one.
 */
import { FONT_FILES } from "../../cad/renderer/fonts.js";
import { timeLimit } from "../../core/time-limit.js";
import { STANDARD_FONTS } from "./standard-fonts.js";

/** The file of the predefined CJK CMaps, by the name the module asks for it. */
export const CMAPS = "cmaps.brotli";
/** Of `crates/exav-unpack/src/hayro/cmap/assets/cmaps.brotli`, which the build copies to `wasm/`. */
export const CMAPS_SHA256 = "ddf37af521d904d5646c2fc37b2b7e912dc1b56f0d210190b61f598154758e46";

export interface PdfFonts {
  /**
   * The folder of `@exav/fonts` (Calibri's and Cambria's widths, other
   * scripts, symbols, emoji) as the host serves it, relative to the page. Its
   * `fonts.json` is read when a page first lacks a character.
   */
  url?: string;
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
  /** The package's index, or null when it cannot be had. */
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

/** Every file that comes with the package: the Latin and standard fonts and the CMaps. */
export function packagedUrls(options: PdfFonts = {}): string[] {
  return [...latin.keys(), ...STANDARD_FONTS.keys(), CMAPS].map((name) => packagedUrl(name, options.latinUrl)!);
}

export function createFontStore(options: PdfFonts = {}, fetcher: typeof fetch = (input, init) => fetch(input, init)): FontStore {
  const hashes = new Map<string, string | undefined>();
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

  const readIndex = async (url: string): Promise<Uint8Array | null> => {
    try {
      const json = JSON.parse(new TextDecoder().decode(await bytesAt(new URL("fonts.json", folder(url)).href))) as unknown;
      const list = Array.isArray(json) ? json : (json as { fonts?: unknown } | null)?.fonts;
      const fonts = (Array.isArray(list) ? list : []).filter((f: unknown): f is { file: string; sha256?: unknown } => {
        const file = (f as { file?: unknown } | null)?.file;
        return typeof file === "string" && PLAIN.test(file) && !latin.has(file) && !STANDARD_FONTS.has(file) && file !== CMAPS;
      });
      if (!fonts.length) throw new Error("fonts.json lists no font");
      for (const f of fonts) hashes.set(f.file, typeof f.sha256 === "string" ? f.sha256.toLowerCase() : undefined);
      return new TextEncoder().encode(JSON.stringify({ fonts }));
    } catch (error) {
      console.warn("pdf: the fonts' index could not be loaded", error);
      return null;
    }
  };

  const read = async (name: string): Promise<Uint8Array> => {
    try {
      let url = packagedUrl(name, options.latinUrl);
      if (url === undefined && options.url !== undefined && hashes.has(name)) url = new URL(name, folder(options.url)).href;
      if (url === undefined) throw new Error("not a listed font");
      const bytes = await bytesAt(url);
      // Not to be had where the page is not a secure context.
      const expected = name === CMAPS ? CMAPS_SHA256 : hashes.get(name);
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
    hasPackage: options.url !== undefined,
    index() {
      return (index ??= options.url === undefined ? Promise.resolve(null) : readIndex(options.url));
    },
    file(name) {
      let file = files.get(name);
      if (!file) files.set(name, (file = read(name)));
      return file;
    },
  };
}
