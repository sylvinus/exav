/**
 * A page's text arranged as the file's structure tree has it: elements with
 * the roles a screen reader knows, in the tree's reading order. Only
 * attributes take what the file says.
 */
import { shownName } from "../core/names.js";
import type { StructElement, StructureData } from "./exav/protocol.js";

/** What is put in one element of the layer: the runs of one marked content. */
export interface Piece {
  /** -1 for content the tree does not name. */
  mcid: number;
  nodes: Node[];
}

const ROLES: Record<string, string> = {
  Art: "article",
  BlockQuote: "blockquote",
  Caption: "caption",
  Code: "code",
  Em: "emphasis",
  L: "list",
  LI: "listitem",
  Note: "note",
  P: "paragraph",
  Strong: "strong",
  Table: "table",
  TBody: "rowgroup",
  TD: "cell",
  TFoot: "rowgroup",
  THead: "rowgroup",
  TOC: "list",
  TOCI: "listitem",
  TR: "row",
};

/** What an `H`, a heading with no level of its own, is nested in. */
const SECTIONS = new Set(["Part", "Art", "Sect", "Div"]);

/** A language tag as `lang` takes it, or nothing. */
const language = (tag: string | undefined) => (tag && /^[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8}){0,8}$/.test(tag) ? tag : undefined);

const count = (n: number | undefined) => (Number.isSafeInteger(n) && n! > 1 && n! <= 1000 ? String(n) : undefined);

function headingLevel(elements: readonly StructElement[], at: number): number | null {
  const { role } = elements[at]!;
  const numbered = /^H([1-6])$/.exec(role);
  if (numbered) return Number(numbered[1]);
  if (role !== "H") return null;
  let level = 1;
  for (let p = elements[at]!.parent; p !== undefined && level < 6; p = elements[p]?.parent) if (SECTIONS.has(elements[p]?.role ?? "")) level++;
  return level;
}

function element(elements: readonly StructElement[], at: number): HTMLElement {
  const data = elements[at]!;
  const node = document.createElement("div");
  const set = (name: string, value: string | undefined) => value !== undefined && node.setAttribute(name, value);
  const alt = data.alt ? shownName(data.alt) : "";
  const level = headingLevel(elements, at);
  if (level !== null) {
    node.setAttribute("role", "heading");
    node.setAttribute("aria-level", String(level));
  } else if (data.role === "Figure" || data.role === "Formula") node.setAttribute("role", alt ? "img" : "figure");
  else if (data.role === "TH") node.setAttribute("role", data.scope === "row" ? "rowheader" : "columnheader");
  else set("role", Object.hasOwn(ROLES, data.role) ? ROLES[data.role] : alt ? "img" : undefined);
  if (alt) node.setAttribute("aria-label", alt);
  if (data.role === "TD" || data.role === "TH") {
    set("aria-colspan", count(data.colSpan));
    set("aria-rowspan", count(data.rowSpan));
  }
  set("lang", language(data.lang));
  return node;
}

/**
 * `pieces`, in drawing order, put in `into` as the elements of `structure` that
 * hold them, in the tree's order. What the tree does not name comes after.
 */
export function arrange(into: ParentNode & HTMLElement | DocumentFragment, pieces: readonly Piece[], structure: StructureData): void {
  const { elements, content } = structure;
  const byId = new Map<number, Piece[]>();
  for (const piece of pieces) {
    const same = byId.get(piece.mcid);
    if (same) same.push(piece);
    else byId.set(piece.mcid, [piece]);
  }
  const made = new Map<number, HTMLElement>();
  /** The element of `at`, made with those above it that are not there yet. */
  const ensure = (at: number): ParentNode => {
    const missing: number[] = [];
    // A parent comes before its children: a chain that does not is cut.
    for (let i = at, last = elements.length; elements[i] && i < last && !made.has(i); last = i, i = elements[i]!.parent ?? -1) missing.push(i);
    for (const i of missing.reverse()) {
      const node = element(elements, i);
      const parent = elements[i]!.parent;
      ((parent !== undefined && made.get(parent)) || into).append(node);
      made.set(i, node);
    }
    return made.get(at) ?? into;
  };
  const used = new Set<Piece>();
  for (const [mcid, at] of content) {
    const parent = ensure(at);
    for (const piece of byId.get(mcid) ?? []) {
      if (used.has(piece)) continue;
      used.add(piece);
      parent.append(...piece.nodes);
    }
  }
  for (const piece of pieces) if (!used.has(piece)) into.append(...piece.nodes);
}

/** The document's language, for the layer as a whole. */
export function layerLanguage(structure: StructureData): string | undefined {
  return language(structure.lang);
}
