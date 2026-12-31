/**
 * The faces an Office file is laid out with: the viewer's Latin ones, and from
 * the font packages the host serves those of the families it names and of the
 * scripts it writes. Which file is which is read from their `fonts.json` alone.
 */
import { FONT_FILES } from "../../cad/renderer/fonts.js";
import type { FontStore } from "../../pdf/exav/fonts.js";
import type { OfficeFont } from "../../pdf/exav/protocol.js";

export interface Needs {
  families: string[];
  /** Ranges of code points, both ends included. */
  chars: [number, number][];
}

/** A font of `fonts.json`. */
export interface Listed {
  file: string;
  family: string;
  style?: string;
  weight?: number;
  scripts?: string[];
  aliases?: string[];
  standsFor?: string[];
  ranges?: [number, number][];
}

/** A file and the name it is registered under. */
export interface Chosen {
  file: string;
  family: string;
  bold: boolean;
  italic: boolean;
}

/** The families the viewer's own fonts have the widths of. */
const OWN: Record<string, string[]> = {
  sans: ["Arimo", "Arial", "Helvetica"],
  serif: ["Tinos", "Times New Roman", "Times"],
  mono: ["Cousine", "Courier New", "Courier"],
};

const overlaps = (ranges: [number, number][], first: number, last: number) => ranges.some(([from, to]) => from <= last && to >= first);

/** The CJK language of the characters, or undefined when there are none. */
function cjk(chars: [number, number][]): string | undefined {
  if (overlaps(chars, 0x3040, 0x30ff)) return "ja";
  if (overlaps(chars, 0xac00, 0xd7af) || overlaps(chars, 0x1100, 0x11ff)) return "ko";
  if (overlaps(chars, 0x3400, 0x9fff) || overlaps(chars, 0xf900, 0xfaff) || overlaps(chars, 0x20000, 0x3ffff)) return "zh-Hans";
  return undefined;
}

/** The packages' files for `needs`, in the order they are to be tried. */
export function choose(needs: Needs, listed: readonly Listed[]): Chosen[] {
  const out: Chosen[] = [];
  const seen = new Set<string>();
  const add = (font: Listed, family: string) => {
    const chosen = { file: font.file, family, bold: (font.weight ?? 400) >= 600, italic: font.style === "italic" };
    const key = `${chosen.file}\n${family}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(chosen);
  };
  for (const wanted of needs.families) {
    const name = wanted.toLowerCase();
    const named = (font: Listed) => [font.family, ...(font.aliases ?? []), ...(font.standsFor ?? [])].some((n) => n.toLowerCase() === name);
    for (const font of listed) if (named(font)) add(font, wanted);
  }
  for (const font of listed) {
    if (font.ranges && needs.chars.some(([first, last]) => overlaps(font.ranges!, first, last))) add(font, font.family);
  }
  const language = cjk(needs.chars);
  if (language) for (const font of listed) if (font.scripts?.includes(language)) add(font, font.family);
  return out;
}

/** The viewer's own face of one style. */
const own = (family: string, bold: boolean, italic: boolean) =>
  FONT_FILES.find((f) => {
    const [low, high] = f.weight.split(" ").map(Number);
    const weight = bold ? 700 : 400;
    return f.family === family && f.style === (italic ? "italic" : "normal") && weight >= low! && weight <= (high ?? low!);
  });

const STYLES = [
  [false, false],
  [true, false],
  [false, true],
  [true, true],
] as const;

const buffer = (bytes: Uint8Array) => bytes.slice().buffer as ArrayBuffer;

/** Regular, bold, italic, bold italic and the sheets' face, for `setFallback`. */
export async function fallbackFaces(store: FontStore): Promise<ArrayBuffer[]> {
  const faces = [...STYLES, STYLES[0]].map(async ([bold, italic]) => {
    const font = own("sans", bold, italic);
    const bytes = font ? await store.file(font.file) : new Uint8Array(0);
    if (!bytes.length) throw new Error("the viewer's fonts could not be read");
    return buffer(bytes);
  });
  return Promise.all(faces);
}

export async function officeFonts(store: FontStore, needs: string): Promise<OfficeFont[]> {
  const asked = JSON.parse(needs) as Needs;
  const chosen: Chosen[] = [];
  const names = new Set(asked.families.map((f) => f.toLowerCase()));
  for (const [generic, families] of Object.entries(OWN)) {
    for (const family of families) {
      if (!names.has(family.toLowerCase())) continue;
      for (const [bold, italic] of STYLES) {
        const font = own(generic, bold, italic);
        if (font) chosen.push({ file: font.file, family, bold, italic });
      }
    }
  }
  const index = store.hasPackage ? await store.index() : null;
  if (index) chosen.push(...choose(asked, (JSON.parse(new TextDecoder().decode(index)) as { fonts: Listed[] }).fonts));
  const fonts = await Promise.all(
    chosen.map(async ({ file, ...face }) => {
      const bytes = await store.file(file);
      return bytes.length ? { ...face, data: buffer(bytes) } : null;
    }),
  );
  return fonts.filter((f): f is OfficeFont => f !== null);
}
