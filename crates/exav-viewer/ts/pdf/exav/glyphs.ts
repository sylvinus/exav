/**
 * The glyphs of characters no font file has, drawn with the device's own fonts
 * on a canvas of the worker. The coverage goes to the module; the document and
 * the host hear nothing of the fonts there are.
 */

/** A glyph's coverage, a byte a pixel, placed in pixels against its origin on the baseline. */
export interface Glyph {
  width: number;
  height: number;
  /** Of the left edge, right of the origin. */
  left: number;
  /** Of the top edge, above the baseline. */
  top: number;
  advance: number;
  alpha: Uint8Array;
}

/** The glyph of `ch` at `em` pixels, or null when the device has none. */
export type DrawGlyph = (ch: number, flags: number, em: number) => Glyph | null;

/** What is used of the module `exav_viewer_pdf`. */
export interface GlyphModule {
  addGlyph(ch: number, flags: number, em: number, width: number, height: number, left: number, top: number, advance: number, alpha: Uint8Array): boolean;
}

/** The languages of `flags >> 4`: none, then Japan1, GB1, CNS1 and Korea1. */
const LANGUAGES = ["", "ja", "zh-CN", "zh-TW", "ko"];

/** A code point no font has a glyph for. */
const NO_CHARACTER = 0x10ffff;

/** Private use means what a document's own fonts say, and unassigned means nothing. */
const UNDRAWABLE = /[\p{Co}\p{Cn}]/u;

/**
 * Whether `made` is what the device draws for a character it has no glyph for,
 * given what it drew for one that has none: nothing, the same picture, or a box
 * of the same size and edges with the code point written in it.
 */
export function isNoGlyph(made: Glyph, none: Glyph): boolean {
  if (!made.width || !made.height) return true;
  const { width, height } = made;
  if (width !== none.width || height !== none.height || made.left !== none.left || made.top !== none.top) return false;
  if (Math.abs(made.advance - none.advance) > 0.01) return false;
  for (let y = 0; y < height; y++) {
    const step = y === 0 || y === height - 1 ? 1 : Math.max(1, width - 1);
    for (let x = 0; x < width; x += step) {
      if (made.alpha[y * width + x] !== none.alpha[y * width + x]) return false;
    }
  }
  return true;
}

/** The inked part of `rgba`, against the origin (x0, y0). */
function cut(rgba: Uint8ClampedArray, wide: number, high: number, x0: number, y0: number, advance: number): Glyph {
  let left = wide;
  let top = high;
  let right = -1;
  let bottom = -1;
  for (let y = 0; y < high; y++) {
    for (let x = 0; x < wide; x++) {
      if (!rgba[(y * wide + x) * 4 + 3]) continue;
      left = Math.min(left, x);
      right = Math.max(right, x);
      top = Math.min(top, y);
      bottom = y;
    }
  }
  // Ink in the margins of all four sides is not the drawing: a browser that
  // hides what a canvas holds gives back a filled or random picture.
  const hidden = left === 0 && top === 0 && right === wide - 1 && bottom === high - 1;
  if (right < 0 || hidden) return { width: 0, height: 0, left: 0, top: 0, advance, alpha: new Uint8Array(0) };
  const width = right - left + 1;
  const height = bottom - top + 1;
  const alpha = new Uint8Array(width * height);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) alpha[y * width + x] = rgba[((top + y) * wide + left + x) * 4 + 3]!;
  }
  return { width, height, left: left - x0, top: y0 - top, advance, alpha };
}

/** A drawer on an OffscreenCanvas, or null where there is none to draw on. */
export function createGlyphDrawer(): DrawGlyph | null {
  if (typeof OffscreenCanvas !== "function") return null;
  const canvas = new OffscreenCanvas(1, 1);
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;
  const nones = new Map<string, Glyph>();

  const draw = (text: string, font: string, lang: string, em: number): Glyph => {
    const set = () => {
      ctx.font = font;
      // One code point has another form in each language.
      if ("lang" in ctx) (ctx as { lang: string }).lang = lang || "inherit";
    };
    set();
    const advance = ctx.measureText(text).width;
    // Room for marks left of the origin, and above and below the line. A wider
    // glyph than 8 em is cut.
    const wide = Math.ceil(Math.min(advance, 6 * em)) + 2 * em;
    const high = Math.ceil(2.25 * em);
    const x0 = em;
    const y0 = Math.ceil(1.5 * em);
    // Sizing a canvas clears it and its state.
    canvas.width = wide;
    canvas.height = high;
    set();
    ctx.fillText(text, x0, y0);
    return cut(ctx.getImageData(0, 0, wide, high).data, wide, high, x0, y0, advance);
  };

  return (ch, flags, em) => {
    const text = String.fromCodePoint(ch);
    if (UNDRAWABLE.test(text)) return null;
    const family = flags & 2 ? "monospace" : flags & 1 ? "serif" : "sans-serif";
    const font = `${flags & 8 ? "italic " : ""}${flags & 4 ? "bold " : ""}${em}px ${family}`;
    const lang = LANGUAGES[flags >> 4] ?? "";
    const key = `${font} ${lang}`;
    let none = nones.get(key);
    if (!none) nones.set(key, (none = draw(String.fromCodePoint(NO_CHARACTER), font, lang, em)));
    const made = draw(text, font, lang, em);
    return isNoGlyph(made, none) ? null : made;
  };
}

/**
 * Draws the characters of `list` (code point, flags and pixels an em each, the
 * module's `missingGlyphs`) and gives the module those the device has. Returns
 * how many it took.
 */
export function giveGlyphs(pdf: GlyphModule, list: Uint32Array, draw: DrawGlyph | null): number {
  let given = 0;
  if (!draw) return given;
  for (let i = 0; i + 2 < list.length; i += 3) {
    const [ch, flags, em] = [list[i]!, list[i + 1]!, list[i + 2]!];
    const g = draw(ch, flags, em);
    if (g && pdf.addGlyph(ch, flags, em, g.width, g.height, g.left, g.top, g.advance, g.alpha)) given++;
  }
  return given;
}
