/**
 * The reader's sections sorted by where the page puts them, by the reader's own
 * names (never by translated words). Nothing is dropped: what no place takes
 * goes to `other`.
 */
import type { Item, PackedFile, Section } from "./types.js";

/** A field set apart under "More details", and the section it was in. */
export interface Technical {
  from: string;
  item: Item;
}

/** One invoice, or what the invoices of one file share. */
export interface Scope {
  /** The number, the dates and what else heads an invoice. */
  head: Item[];
  notes: Item[][];
  totals: Item[];
  pay: Item[];
  other: Item[];
  files: PackedFile[];
  /** The titled sections, in the file's order. */
  named: Section[];
}

const HEAD = new Set([
  "number",
  "document_type",
  "document_name",
  "issue_date",
  "issue_time",
  "due_date",
  "tax_point_date",
  "delivery_date",
  "start_date",
  "end_date",
  "description_code",
  "currency",
  "tax_currency",
  "preceding_invoice",
  "preceding_invoice_date",
  "art73",
]);
const TOTALS = new Set(["document_total", "rounding"]);
const PAY = new Set(["payment_reference", "creditor_id"]);
const NOTE = new Set(["note", "subject_code", "content_code"]);

/** Scheme and code list attributes; a tax number's scheme says which number it is. */
function isScheme(item: Item, name: string): boolean {
  return item.l !== "tax_id" && /^(scheme|list)/.test(name);
}

/** VAT is what an invoice's tax is unless it says otherwise: said once for a table, not on each row. */
function withoutVat(tb: NonNullable<Section["tb"]>, from: string, out: Technical[]): NonNullable<Section["tb"]> {
  const isVat = (i: Item) => i.l === "tax_scheme" && i.v === "VAT" && !i.a?.length;
  const vat = tb.r.flat(2).find(isVat);
  if (!vat) return tb;
  out.push({ from, item: vat });
  return { ...tb, r: tb.r.map((row) => row.map((cell) => cell.filter((i) => !isVat(i)))) };
}

/**
 * The sections without their technical fields and scheme identifiers, which go
 * to `out`. Of a table, only the tax scheme "VAT" is.
 */
export function setApart(sections: readonly Section[], out: Technical[], from = ""): Section[] {
  return sections
    .map((s) => {
      const at = s.t && s.t !== "document" && s.t !== "fattura_body" ? s.t : from;
      const items: Item[] = [];
      for (const item of s.i) {
        if (item.x) out.push({ from: at, item });
        else if (item.a?.some(([name]) => isScheme(item, name))) {
          out.push({ from: at, item });
          items.push({ ...item, a: item.a.filter(([name]) => !isScheme(item, name)) });
        } else items.push(item);
      }
      return { ...s, i: items, ...(s.tb && { tb: withoutVat(s.tb, at, out) }), s: setApart(s.s, out, at) };
    })
    .filter((s) => s.i.length || s.tb || s.s.length || s.f.length);
}

export function gather(sections: readonly Section[]): Scope {
  const scope: Scope = { head: [], notes: [], totals: [], pay: [], other: [], files: [], named: [] };
  const take = (items: readonly Item[]) => {
    if (items.some((i) => i.l === "note") && items.every((i) => NOTE.has(i.l))) {
      scope.notes.push([...items]);
      return;
    }
    for (const item of items) {
      if (item.l === "note") scope.notes.push([item]);
      else if (HEAD.has(item.l)) scope.head.push(item);
      else if (TOTALS.has(item.l)) scope.totals.push(item);
      else if (PAY.has(item.l)) scope.pay.push(item);
      else scope.other.push(item);
    }
  };
  const walk = (all: readonly Section[]) => {
    for (const s of all) {
      if (s.t && s.t !== "document" && s.t !== "fattura_body") {
        scope.named.push(s);
        continue;
      }
      take(s.i);
      scope.files.push(...s.f);
      walk(s.s);
    }
  };
  walk(sections);
  return scope;
}

/** The titled sections in a section, however deep in its untitled ones. */
export function titled(s: Section): Section[] {
  return s.s.flatMap((sub) => (sub.t ? [sub] : titled(sub)));
}

/** The files of a section and of its untitled subsections. */
export function ownFiles(s: Section): PackedFile[] {
  return [...s.f, ...s.s.filter((sub) => !sub.t).flatMap(ownFiles)];
}

/** The values of a section and of its untitled subsections, in order. */
export function own(s: Section): Item[] {
  return [...s.i, ...s.s.filter((sub) => !sub.t).flatMap(own)];
}

/** Every value of a section, titled subsections included. */
export function deep(s: Section): Item[] {
  return [...s.i, ...s.s.flatMap(deep)];
}

/** The tables of the sections and their subsections. */
export function tables(sections: readonly Section[]): Section[] {
  return sections.flatMap((s) => [...(s.tb ? [s] : []), ...tables(s.s)]);
}
