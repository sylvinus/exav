/**
 * A page's text from the module's runs: the transparent layer over the drawing,
 * and the boxes of a quote. Only `textContent` takes what the file says.
 */
import { clipRect, findQuote, fold } from "../../core/highlights.js";
import type { PageArea } from "../engine.js";
import { arrange, layerLanguage, type Piece } from "../structure.js";
import type { TextData } from "./protocol.js";

const STRIDE = 10;
const VERTICAL = 1;
const RTL = 2;
const END_OF_LINE = 4;
const SPACE_BEFORE = 8;
const HIDDEN = 16;

/** Past this many runs, a span a line: an element each is more than a page is worth. */
export const MAX_RUN_SPANS = 5000;
/** Elements one layer holds at most. */
export const MAX_SPANS = 100_000;

interface Run {
  text: string;
  /** The first code point of `text` among all the page's. */
  first: number;
  a: number;
  b: number;
  c: number;
  d: number;
  e: number;
  f: number;
  size: number;
  width: number;
  flags: number;
  /** The marked content it is in, or -1. */
  mcid: number;
}

const LIGATURES = /[\ufb00-\ufb06]/g;

/** The runs in reading order, those of hidden layers left out. */
function readRuns(data: TextData): Run[] {
  const { text, starts, runs, order } = data;
  const count = starts.length - 1;
  const first = new Int32Array(count);
  let points = 0;
  for (let i = 0; i < count; i++) {
    first[i] = points;
    for (const _ of text.substring(starts[i]!, starts[i + 1]!)) points++;
  }
  const out: Run[] = [];
  for (const i of order) {
    if (i >= count) continue;
    const at = i * STRIDE;
    const [a, b, c, d, e, f, size, width, flags] = runs.subarray(at, at + 9) as unknown as number[];
    if (flags! & HIDDEN) continue;
    out.push({ text: text.substring(starts[i]!, starts[i + 1]!), first: first[i]!, a: a!, b: b!, c: c!, d: d!, e: e!, f: f!, size: size!, width: width!, flags: flags!, mcid: runs[at + 9] ?? -1 });
  }
  return out;
}

let measuring: CanvasRenderingContext2D | null | undefined;

/** Width of `text` in the layer's font at `size` px; null without a canvas to measure on. */
function measureText(text: string, size: number): number | null {
  if (measuring === undefined) {
    try {
      measuring = document.createElement("canvas").getContext("2d");
    } catch {
      measuring = null;
    }
  }
  if (!measuring) return null;
  measuring.font = "100px sans-serif";
  return (measuring.measureText(text).width * size) / 100;
}

/** The runs of one line as one, along the baseline of the first. */
function joinLine(line: Run[]): Run {
  const first = line[0]!;
  const last = line[line.length - 1]!;
  const end = (last.e + last.a * last.width - first.e) * first.a + (last.f + last.b * last.width - first.f) * first.b;
  return {
    ...first,
    text: line.map((r, i) => (i && r.flags & SPACE_BEFORE ? ` ${r.text}` : r.text)).join(""),
    width: end > 0 ? end : line.reduce((n, r) => n + r.width, 0),
    flags: (first.flags & ~END_OF_LINE) | (last.flags & END_OF_LINE),
  };
}

function lines(runs: Run[]): Run[] {
  const out: Run[] = [];
  let line: Run[] = [];
  for (const run of runs) {
    // Runs of two marked contents belong to two elements.
    if (line.length && line[0]!.mcid !== run.mcid) {
      out.push(joinLine(line));
      line = [];
    }
    line.push(run);
    if (run.flags & END_OF_LINE) {
      out.push(joinLine(line));
      line = [];
    }
  }
  if (line.length) out.push(joinLine(line));
  return out;
}

/** Builds the layer in `container`, for a page of `page` points. True when not all of the text is in it. */
export function buildTextLayer(container: HTMLElement, data: TextData, page: { width: number; height: number }, measure = measureText): boolean {
  let runs = readRuns(data);
  if (runs.length > MAX_RUN_SPANS) runs = lines(runs);
  const cut = runs.length > MAX_SPANS;
  if (cut) runs.length = MAX_SPANS;
  // The module's lengths count the page's user unit already.
  container.style.setProperty("--total-scale-factor", "var(--scale-factor)");
  const layer = document.createDocumentFragment();
  const pieces: Piece[] = runs.map((run) => ({ mcid: run.mcid, nodes: [] }));
  runs.forEach((run, i) => {
    const span = document.createElement("span");
    const text = run.text.replace(LIGATURES, (c) => c.normalize("NFKC"));
    const next = runs[i + 1];
    const spaced = !(run.flags & END_OF_LINE) && next && next.flags & SPACE_BEFORE && !text.endsWith(" ");
    span.textContent = spaced ? `${text} ` : text;
    // The top left corner: an ascent of 0.8 em above the baseline's start.
    span.style.left = `${((run.e - run.c * 0.8 * run.size) / page.width) * 100}%`;
    span.style.top = `${((run.f - run.d * 0.8 * run.size) / page.height) * 100}%`;
    span.style.fontFamily = "sans-serif";
    span.style.setProperty("--font-height", `${run.size}px`);
    const angle = (Math.atan2(run.b, run.a) * 180) / Math.PI;
    if (angle) span.style.setProperty("--rotate", `${angle}deg`);
    const natural = measure(text, run.size);
    if (natural && run.width > 0) span.style.setProperty("--scale-x", String(run.width / natural));
    if (run.flags & RTL) span.dir = "rtl";
    pieces[i]!.nodes.push(span);
    if (run.flags & END_OF_LINE) {
      const br = document.createElement("br");
      br.setAttribute("role", "presentation");
      pieces[i]!.nodes.push(br);
    }
  });
  const { structure } = data;
  if (structure) {
    arrange(layer, pieces, structure);
    const lang = layerLanguage(structure);
    if (lang) container.lang = lang;
  } else for (const piece of pieces) layer.append(...piece.nodes);
  container.append(layer);
  return cut;
}

/** A page's text folded for matching (`fold`), each character traced back to its run. */
export interface TextIndex {
  chars: string;
  /** The run, and the code point in it, of each folded character. */
  run: number[];
  point: number[];
  runs: Run[];
  edges: Float32Array;
}

export function indexRuns(data: TextData): TextIndex {
  const out: TextIndex = { chars: "", run: [], point: [], runs: readRuns(data), edges: data.edges };
  out.runs.forEach((run, r) => {
    // The code point each code unit of the run belongs to.
    const points: number[] = [];
    let n = 0;
    for (const c of run.text) {
      for (let i = 0; i < c.length; i++) points.push(n);
      n++;
    }
    const f = fold(run.text);
    out.chars += f.chars;
    for (const i of f.from) {
      out.run.push(r);
      out.point.push(points[i]!);
    }
  });
  return out;
}

/** The box of the code points `[from, to)` of a run, in fractions of the page. */
function runArea(index: TextIndex, run: Run, from: number, to: number, page: { width: number; height: number }): PageArea | null {
  let x0 = Infinity;
  let x1 = -Infinity;
  for (let i = (run.first + from) * 2; i < (run.first + to) * 2; i++) {
    const x = index.edges[i]!;
    x0 = Math.min(x0, x);
    x1 = Math.max(x1, x);
  }
  if (!(x1 >= x0)) return null;
  const [top, bottom] = run.flags & VERTICAL ? [-0.5 * run.size, 0.5 * run.size] : [-0.8 * run.size, 0.2 * run.size];
  const xs: number[] = [];
  const ys: number[] = [];
  for (const x of [x0, x1]) {
    for (const y of [top!, bottom!]) {
      xs.push(run.a * x + run.c * y + run.e);
      ys.push(run.b * x + run.d * y + run.f);
    }
  }
  return clipRect({
    x: Math.min(...xs) / page.width,
    y: Math.min(...ys) / page.height,
    width: (Math.max(...xs) - Math.min(...xs)) / page.width,
    height: (Math.max(...ys) - Math.min(...ys)) / page.height,
  });
}

/** A box per run that the folded characters `[start, end)` of each range cover. */
function rangeAreas(index: TextIndex, page: { width: number; height: number }, ranges: { start: number; end: number }[]): PageArea[] {
  const areas: PageArea[] = [];
  for (const { start, end } of ranges) {
    const first = index.run[start]!;
    const last = index.run[end - 1]!;
    for (let r = first; r <= last; r++) {
      const run = index.runs[r]!;
      const points = [...run.text];
      const from = r === first ? index.point[start]! : 0;
      const to = r === last ? index.point[end - 1]! + 1 : points.length;
      // A run of spaces between two lines of the quote is no part of it.
      if (!points.slice(from, to).join("").trim()) continue;
      const area = runArea(index, run, from, to, page);
      if (area) areas.push(area);
    }
  }
  return areas;
}

/** The boxes of `quote` (`findQuote`); null when not found. */
export function quoteAreas(index: TextIndex, page: { width: number; height: number }, quote: string): PageArea[] | null {
  const found = findQuote(index.chars, quote);
  if (!found) return null;
  const areas = rangeAreas(index, page, found);
  return areas.length ? areas : null;
}

/** Every place `query` is on the page, the boxes of each. */
export function allAreas(index: TextIndex, page: { width: number; height: number }, query: string): PageArea[][] {
  const wanted = fold(query).chars;
  const out: PageArea[][] = [];
  if (!wanted.trim()) return out;
  for (let at = index.chars.indexOf(wanted); at >= 0; at = index.chars.indexOf(wanted, at + wanted.length)) {
    const areas = rangeAreas(index, page, [{ start: at, end: at + wanted.length }]);
    if (areas.length) out.push(areas);
  }
  return out;
}
