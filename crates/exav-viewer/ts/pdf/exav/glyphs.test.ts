// @vitest-environment node
import { describe, expect, it, vi } from "vitest";

import { createGlyphDrawer, giveGlyphs, isNoGlyph, type Glyph } from "./glyphs.js";

/** A glyph from rows of `#` (covered) and `.`. */
function glyph(rows: string[], over: Partial<Glyph> = {}): Glyph {
  const alpha = Uint8Array.from(rows.join(""), (c) => (c === "#" ? 255 : 0));
  return { width: rows[0]?.length ?? 0, height: rows.length, left: 1, top: 4, advance: 6, alpha, ...over };
}

/** A box with its code point written in it, as Firefox draws a character it lacks. */
const box = (inside: string) => glyph(["#####", `#${inside}#`, "#...#", "#####"]);

describe("what the device draws for a character it has no glyph for", () => {
  it("is nothing, the same picture, or a box of the same edges", () => {
    expect(isNoGlyph(glyph([]), box("#.#"))).toBe(true);
    expect(isNoGlyph(box("#.#"), box("#.#"))).toBe(true);
    expect(isNoGlyph(box(".##"), box("#.#"))).toBe(true);
  });

  it("is not a picture of other edges, size, place or advance", () => {
    const none = box("#.#");
    expect(isNoGlyph(glyph(["#####", "#...#", "#...#", "##.##"]), none)).toBe(false);
    expect(isNoGlyph(glyph(["#####", "#####"]), none)).toBe(false);
    expect(isNoGlyph({ ...none, top: 5 }, none)).toBe(false);
    expect(isNoGlyph({ ...none, advance: 7 }, none)).toBe(false);
  });

  it("is not asked for a character of private use or none", () => {
    const drawn: string[] = [];
    let text = "";
    const ctx = {
      font: "",
      measureText: () => ({ width: 2 }),
      fillText: (t: string) => void drawn.push((text = t)),
      getImageData: (_x: number, _y: number, w: number, h: number) => {
        // A canvas that does not give back what was drawn on it.
        if (text === "?") return { data: new Uint8ClampedArray(w * h * 4).fill(255) };
        const data = new Uint8ClampedArray(w * h * 4);
        // A pixel at the origin, one up, for a character there is.
        if (text !== "\u{10ffff}") data[((6 - 1) * w + 4) * 4 + 3] = 200;
        return { data };
      },
    };
    vi.stubGlobal(
      "OffscreenCanvas",
      class {
        getContext = () => ctx;
      },
    );
    const draw = createGlyphDrawer()!;
    expect(draw(0xe123, 0, 4)).toBeNull();
    expect(draw(0x3fff0, 0, 4)).toBeNull();
    expect(drawn).toEqual([]);
    expect(draw(0x3042, 0, 4)).toEqual({ width: 1, height: 1, left: 0, top: 1, advance: 2, alpha: Uint8Array.of(200) });
    expect(draw("?".codePointAt(0)!, 0, 4)).toBeNull();
    vi.unstubAllGlobals();
  });

  it("is not given to the module", () => {
    const addGlyph = vi.fn(() => true);
    const draw = (ch: number) => (ch === 0x3042 ? glyph(["#"]) : null);
    const given = giveGlyphs({ addGlyph }, Uint32Array.from([0x3042, 17, 64, 0x3043, 0, 128]), draw);
    expect(given).toBe(1);
    expect(addGlyph.mock.calls).toEqual([[0x3042, 17, 64, 1, 1, 1, 4, 6, Uint8Array.of(255)]]);
  });
});
