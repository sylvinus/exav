/** `Invoice::to_json` of exav-render's `invoice` reader. */

/** One value, as the file writes it. */
export interface Item {
  /** The key of its label (`words.ts`), "" in a table column of its own. */
  l: string;
  v: string;
  /** The code list `v` is a code of. */
  c?: string;
  /** The element's attributes. */
  a?: [name: string, value: string][];
  /** A technical field, which the page sets apart. */
  x?: 1;
}

/** A file packed in the XML as base64. */
export interface PackedFile {
  n: string;
  m: string;
  d: string;
}

export interface Section {
  t: string;
  i: Item[];
  /** `c`: the columns; `r`: rows of cells, one per column. */
  tb?: { c: string[]; r: Item[][][] };
  s: Section[];
  f: PackedFile[];
}

export interface Invoice {
  syntax: "ubl" | "cii" | "fatturapa";
  title: "invoice" | "credit_note" | "self_billed_invoice" | "self_billed_credit_note" | "freight_invoice" | "fattura" | "fattura_credit_note";
  sections: Section[];
  /** Read out of a signed envelope, whose signature is not checked. */
  signed?: boolean;
  /** Elements holding text that no section shows: "parent/name", how many. */
  unshown: [name: string, count: number][];
  /** False when a strict read finds what the lenient one passed over. */
  wellFormed: boolean;
}
