/**
 * Text search in a drawing: the text runs the tessellator hands the page
 * (`ParsedDrawing.texts` and `textStrings`), matched as the PDF find matches:
 * case, accents and ligatures do not count, and neither do spaces and
 * punctuation (`fold` of `../core/highlights.ts`), so that "a-12" finds "A 12".
 *
 * A run is searched whole and on its own: a hit never spans two runs (two
 * lines of a note, two cells of a table). Text drawn in the stroke font is
 * lines among the strokes, and its runs are in the records too, marked
 * `searchOnly`: they are searched like the others.
 *
 * A hit's box is made from the advances of the characters in their face, as
 * the tessellator measures them (`faceAdvances` of the engine, without the
 * kerning the browser adds when it draws); where they are not known, from an
 * average.
 *
 * A run on a layer that is not shown is not searched: no hit, no box over text
 * that is not drawn.
 */
import { fold, MAX_FIND_QUERY } from "../core/highlights.js";
import { TEXT_RECORD_BYTES } from "./renderer/text-layout.js";

/** A hit's box, `[minX, minY, maxX, maxY]` in the drawing's local coordinates (the camera's). */
export type Box = [number, number, number, number];

export interface Hit {
  box: Box;
}

/** What a search reads besides the records. */
export interface FindOptions {
  signal?: AbortSignal;
  /** Whether a layer (a record's `attr` and 0xFFFF) is shown; every layer where none is given. */
  visible?: (layer: number) => boolean;
  /** The advance of a character in a face, in cap heights, by `advanceKey`; the average where it is not in it. */
  advances?: ReadonlyMap<string, number>;
}

/**
 * The face byte of a stroke run in a shape font of unknown widths. The shape
 * fonts whose widths the engine knows count down from it.
 */
export const STROKE_FACE = 255;
/** No outline face's byte reaches it. */
const STROKE_FACES_FROM = 250;

/** The key of a character in a face in the map of advances. */
export const advanceKey = (face: number, ch: string): string => `${face}\u0000${ch}`;

/** The face a record is drawn in, for the advances. */
const faceOf = (view: DataView, o: number): number => view.getUint8(o + 44);

/** What a search found: the hits in reading order, and whether more were left unlooked for at `maxHits`. */
export interface Found {
  hits: Hit[];
  capped: boolean;
}

/**
 * How far a character advances, in cap heights, where the engine has not said
 * (it failed, or the file's text came before it answered): near enough to
 * centre the view on the hit.
 */
const ADVANCE = 0.8;
/**
 * How far below the baseline a descender reaches, in cap heights, for the
 * stroke font and for each family (sans, serif, mono): exav-render's
 * `descent` of text.rs, which places Bottom and Middle text.
 */
const DESCENT = { stroke: 1 / 3, family: [434 / 1409, 442 / 1341, 615 / 1349] } as const;
const descentOf = (face: number): number => (face >= STROKE_FACES_FROM ? DESCENT.stroke : (DESCENT.family[face >> 2] ?? DESCENT.family[0]));

// Alignments of a record (`layoutText` places a run by the same codes).
const H_CENTER = 1;
const H_RIGHT = 2;
const H_ALIGNED = 3;
const H_MIDDLE = 4;
const H_FIT = 5;
const V_BOTTOM = 1;
const V_MIDDLE = 2;
const V_TOP = 3;

/** The query as it is matched: letters and digits, lower case, no accents. */
export function folded(query: string): string {
  return fold(query.slice(0, MAX_FIND_QUERY)).chars;
}

/**
 * How far along the run each character starts, in cap heights, by UTF-16
 * index (`text.length + 1` entries): the face's advances, or the average
 * where a character is not in `advances`.
 */
function offsets(text: string, face: number, advances: ReadonlyMap<string, number> | undefined): number[] {
  const at: number[] = [];
  let pen = 0;
  for (const ch of text) {
    // A character of two UTF-16 units starts where its first does.
    for (let k = 0; k < ch.length; k++) at.push(pen);
    pen += advances?.get(advanceKey(face, ch)) ?? ADVANCE;
  }
  at.push(pen);
  return at;
}

/** The box of characters `from` to `to` (end excluded) of the run `index`, whose text is `text`. */
function boxOf(view: DataView, index: number, text: string, from: number, to: number, advances: ReadonlyMap<string, number> | undefined): Box | null {
  const o = index * TEXT_RECORD_BYTES;
  const [x, y, ux, uy, vx, vy] = [0, 4, 8, 12, 16, 20].map((k) => view.getFloat32(o + k, true)) as [number, number, number, number, number, number];
  const h = view.getUint8(o + 38);
  const v = view.getUint8(o + 39);
  const face = faceOf(view, o);
  const descent = descentOf(face);
  const along = offsets(text, face, advances);
  const width = along[text.length]!;
  const dx = h === H_CENTER || h === H_MIDDLE || h === H_ALIGNED || h === H_FIT ? -width / 2 : h === H_RIGHT ? -width : 0;
  const dy = h === H_MIDDLE ? -(1 - descent) / 2 : v === V_BOTTOM ? descent : v === V_MIDDLE ? -0.5 : v === V_TOP ? -1 : 0;
  const a = [dx + along[from]!, dx + along[to]!];
  const b = [dy - descent, dy + 1];
  const xs: number[] = [];
  const ys: number[] = [];
  for (const s of a)
    for (const t of b) {
      xs.push(x + s * ux + t * vx);
      ys.push(y + s * uy + t * vy);
    }
  const box: Box = [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
  return box.every(Number.isFinite) ? box : null;
}

/** Time a slice of the search may take before the page gets a turn, in milliseconds. */
const SLICE_MS = 12;

const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/**
 * The runs of `records` (their text in `strings`) that hold `query`, one hit
 * for each place, in reading order: down the drawing, then left to right.
 * At most `maxHits` are looked for (0: all); `capped` says there were more.
 * The search gives the page a turn every few milliseconds and stops, with
 * nothing, as soon as `signal` aborts.
 */
export async function findText(records: ArrayBuffer, strings: Uint8Array, query: string, maxHits: number, options: FindOptions = {}): Promise<Found | null> {
  const { signal, visible, advances } = options;
  const needle = folded(query);
  if (needle.length === 0) return { hits: [], capped: false };
  const view = new DataView(records);
  const runs = Math.floor(records.byteLength / TEXT_RECORD_BYTES);
  const decoder = new TextDecoder("utf-8");
  const hits: Hit[] = [];
  let capped = false;
  let slice = performance.now();
  for (let i = 0; i < runs && !capped; i++) {
    if (performance.now() - slice > SLICE_MS) {
      await tick();
      if (signal?.aborted) return null;
      slice = performance.now();
    }
    const o = i * TEXT_RECORD_BYTES;
    const length = view.getUint16(o + 36, true);
    if (length < 1) continue;
    // Text on a layer that is off or frozen is not drawn: nothing to find.
    if (visible && !visible(view.getUint32(o + 28, true) & 0xffff)) continue;
    const at = view.getUint32(o + 32, true);
    const text = decoder.decode(strings.subarray(at, at + length));
    const f = fold(text);
    for (let start = f.chars.indexOf(needle); start >= 0; start = f.chars.indexOf(needle, start + needle.length)) {
      if (maxHits > 0 && hits.length >= maxHits) {
        capped = true;
        break;
      }
      // Back from the folded characters to the run's own.
      const box = boxOf(view, i, text, f.from[start]!, f.from[start + needle.length - 1]! + 1, advances);
      if (box) hits.push({ box });
    }
  }
  if (signal?.aborted) return null;
  hits.sort((p, q) => q.box[1] + q.box[3] - (p.box[1] + p.box[3]) || p.box[0] + p.box[2] - (q.box[0] + q.box[2]));
  return { hits, capped };
}

/**
 * The characters the runs use in each face (the stroke font's is `STROKE_FACE`),
 * each once: those whose advances `findText` needs, to be asked of the
 * engine (`advances`) and put in the map by `advanceKey`.
 */
export function facesAndChars(records: ArrayBuffer, strings: Uint8Array): { face: number; text: string }[] {
  const view = new DataView(records);
  const runs = Math.floor(records.byteLength / TEXT_RECORD_BYTES);
  const decoder = new TextDecoder("utf-8");
  const seen = new Map<number, Set<string>>();
  for (let i = 0; i < runs; i++) {
    const o = i * TEXT_RECORD_BYTES;
    const length = view.getUint16(o + 36, true);
    if (length < 1) continue;
    const face = faceOf(view, o);
    let chars = seen.get(face);
    if (!chars) seen.set(face, (chars = new Set()));
    const at = view.getUint32(o + 32, true);
    for (const ch of decoder.decode(strings.subarray(at, at + length))) chars.add(ch);
  }
  return [...seen].map(([face, chars]) => ({ face, text: [...chars].join("") }));
}

/**
 * The camera, `{ cx, cy, scale }` (local units per device pixel), that brings
 * `box` into the middle of a canvas of `width` by `height` device pixels: at
 * the scale it has if that shows the hit at a readable size (a quarter of the
 * width at most, a tenth of the height), else the one that does, never
 * past `minScale`.
 */
export function aimAt(box: Box, view: { scale: number; width: number; height: number; minScale: number }): { cx: number; cy: number; scale: number } {
  const w = box[2] - box[0];
  const h = box[3] - box[1];
  const wanted = Math.max(w / (0.25 * view.width), h / (0.1 * view.height));
  const scale = Math.max(view.minScale, Math.min(view.scale, wanted > 0 ? wanted : view.scale));
  return { cx: (box[0] + box[2]) / 2, cy: (box[1] + box[3]) / 2, scale };
}
