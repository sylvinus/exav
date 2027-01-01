/**
 * The page of an invoice, laid out as a paper one from the reader's data. Every
 * string of the file goes in by `textContent`, its bidirectional controls made
 * visible, in a `<bdi>` of its own: nothing it says is markup, a link or a
 * request.
 */
import { bytesText } from "../core/messages.js";
import { sanitize } from "../text/decode.js";
import { deep, gather, own, ownFiles, setApart, tables, titled, type Scope, type Technical } from "./model.js";
import type { Invoice, Item, PackedFile, Section } from "./types.js";
import type { Say } from "./words.js";

export interface PageActions {
  showXml(): void;
  openPacked(file: PackedFile, button: HTMLButtonElement): void;
  /** Null: no Save button. */
  savePacked: ((file: PackedFile, button: HTMLButtonElement) => void) | null;
}

/** Rows of a table drawn together, so that a long one does not hold the page. */
const ROWS = 200;

const PARTIES = new Set(["seller", "buyer", "payee", "tax_representative", "invoicee", "invoicer", "intermediary", "delivery", "ship_from"]);
const ADJUSTMENTS = new Set(["allowances", "discount", "withholding", "welfare_fund", "stamp_duty"]);
const TAXES = new Set(["taxes", "tax_total_section"]);
const PAYMENTS = new Set(["payment", "payment_terms", "prepayment"]);
const PLACED = new Set([...PARTIES, ...ADJUSTMENTS, ...TAXES, ...PAYMENTS, "lines", "totals"]);
/** The totals in the order they add up; the file's other ones come before the last. */
const TOTAL_ORDER = ["lines_total", "allowances_total", "charges_total", "total_without_tax", "tax_total", "document_total", "total_with_tax", "paid_amount", "rounding", "amount_due"];
/** What the amount at the top of the page is, the first the file has. */
const HERO = ["amount_due", "document_total", "total_with_tax"];
const META_FIRST = ["number", "issue_date", "due_date"];
const PARTY_FIRST = ["tax_id", "tax_id_country", "fiscal_code", "tax_scheme", "tax_regime", "email", "phone"];

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (className) e.className = className.replace(/(\S+)/g, "exav-viewer-invoice-$1");
  if (text !== undefined) e.textContent = text;
  return e;
}

const heading = (level: number, text: string, className?: string) => el(`h${Math.min(level, 6)}` as "h2", className, text);

/** A string of the file. */
const theirs = (text: string) => el("bdi", undefined, sanitize(text));

/** The size of what a base64 text holds. */
export function packedSize(data: string): number {
  const padding = data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0;
  return Math.max(0, Math.floor((data.length * 3) / 4) - padding);
}

/** The browser's name of a country or a currency, or "". */
function displayName(say: Say, type: "region" | "currency", code: string): string {
  if (!/^[A-Za-z]{2,3}$/.test(code)) return "";
  try {
    const name = new Intl.DisplayNames([say.language], { type, fallback: "none" }).of(code);
    return name ?? "";
  } catch {
    return "";
  }
}

/** The name of `code` in `list`, or "" when the page has none. */
export function codeName(say: Say, list: string, code: string): string {
  if (list === "country") return displayName(say, "region", code);
  if (list === "currency") return displayName(say, "currency", code);
  const key = `${list}.${code}`;
  const name = say(key);
  return name === key ? "" : name;
}

/** A value: the file's text, then what its attributes add. */
function value(say: Say, item: Item): DocumentFragment {
  const out = document.createDocumentFragment();
  const name = item.c ? codeName(say, item.c, item.v) : "";
  if (name) {
    out.append(name, " (", theirs(item.v), ")");
  } else {
    out.append(theirs(item.v));
  }
  for (const [attr, v] of item.a ?? []) {
    out.append(" ");
    if (attr === "currencyID") {
      const currency = el("span", "currency");
      currency.append(theirs(v));
      out.append(currency);
    } else if (attr === "unitCode") {
      const unit = el("span", "unit");
      const known = codeName(say, "unit", v);
      if (known) unit.append(known, " (", theirs(v), ")");
      else unit.append(theirs(v));
      out.append(unit);
    } else {
      const extra = el("span", "attribute");
      extra.append("(", theirs(attr), " ", theirs(v), ")");
      out.append(extra);
    }
  }
  return out;
}

/** A label and its value, as a row of a `<dl>`. */
function pair(say: Say, item: Item, label: string | Node = item.l ? say(item.l) : ""): HTMLElement {
  const row = el("div", "value");
  const dt = el("dt");
  dt.append(label);
  const dd = el("dd");
  dd.append(value(say, item));
  row.append(dt, dd);
  return row;
}

function list(say: Say, items: readonly Item[], className: string): HTMLElement {
  const dl = el("dl", className);
  dl.append(...items.map((i) => pair(say, i)));
  return dl;
}

/** Values side by side on one line, their labels for a screen reader only. */
function envelopeLine(say: Say, items: readonly Item[], className = "line"): HTMLElement {
  const line = el("div", className);
  for (const item of items) {
    const dt = el("dt", "sr", say(item.l));
    const dd = el("dd");
    dd.append(value(say, item));
    line.append(dt, dd, " ");
  }
  return line;
}

/** A party as on an envelope: who and where, then what identifies and reaches them. */
function party(say: Say, s: Section, title: string, level: number, actions: PageActions): HTMLElement {
  const out = el("section", "party");
  out.dataset.section = s.t;
  out.append(heading(level, title, "label"));
  let rest = own(s);
  const take = (...labels: string[]) => {
    const found = labels.flatMap((l) => rest.filter((i) => i.l === l));
    rest = rest.filter((i) => !found.includes(i));
    return found;
  };
  const envelope = el("dl", "envelope");
  const add = (items: Item[], className?: string) => {
    if (items.length) envelope.append(envelopeLine(say, items, className));
  };
  const [first, ...others] = take("legal_name", "name", "trading_name");
  const person = take("title", "first_name", "last_name");
  if (first) add([first], "line who");
  add(person, first ? "line" : "line who");
  for (const other of others) add([other], "line aka");
  add(take("street", "house_number"));
  for (const line of take("street2", "address_line")) add([line]);
  add(take("postcode", "city", "region"));
  for (const country of take("country")) add([country]);
  if (envelope.childElementCount) out.append(envelope);
  const known = take(...PARTY_FIRST);
  if (known.length || rest.length) out.append(list(say, [...known, ...rest], "labelled"));
  const packed = ownFiles(s);
  if (packed.length) out.append(files(say, packed, actions));
  for (const sub of titled(s)) out.append(party(say, sub, say(sub.t), level + 1, actions));
  return out;
}

interface Column {
  /** The class of the column's cells. */
  name: string;
  head: string;
  /** The reader's columns whose values are the cell's own, and those under them. */
  main: number[];
  extra?: number[];
  /** The reader's column of further fields, listed under the values. */
  details?: number;
}

/** What a row says besides its columns, each sub-line in a block of its own. */
function details(say: Say, items: readonly Item[], td: HTMLElement): void {
  let block = el("div", "details");
  for (const item of items) {
    if (item.l === "line_number") {
      if (block.childElementCount) td.append(block);
      block = el("div", "details sub-line");
    }
    const one = el("span", "detail");
    if (item.l) one.append(el("span", "label", `${say(item.l === "line_number" ? "sub_line" : item.l)}: `));
    one.append(value(say, item));
    block.append(one, " ");
  }
  if (block.childElementCount) td.append(block);
}

function table(say: Say, caption: string, kind: string, rows: readonly Item[][][], columns: readonly Column[], later: (() => boolean)[]): HTMLElement {
  const table = el("table", `table ${kind}`);
  // The roles are written out: at phone width the rows are drawn as blocks, which takes the table's own from them.
  table.setAttribute("role", "table");
  table.append(el("caption", undefined, caption));
  const head = el("thead");
  head.setAttribute("role", "rowgroup");
  const headRow = el("tr");
  headRow.setAttribute("role", "row");
  for (const column of columns) {
    const th = el("th", `column-${column.name}`, say(column.head));
    th.scope = "col";
    th.setAttribute("role", "columnheader");
    headRow.append(th);
  }
  head.append(headRow);
  const body = el("tbody");
  body.setAttribute("role", "rowgroup");
  table.append(head, body);
  let at = 0;
  const more = () => {
    for (const row of rows.slice(at, at + ROWS)) {
      const tr = el("tr");
      tr.setAttribute("role", "row");
      for (const column of columns) {
        const td = el("td", `column-${column.name}`);
        td.setAttribute("role", "cell");
        td.dataset.label = say(column.head);
        for (const [from, className] of [
          [column.main, undefined],
          [column.extra ?? [], "under"],
        ] as const) {
          for (const item of from.flatMap((i) => row[i] ?? [])) {
            const line = el("div", className);
            line.append(value(say, item));
            td.append(line);
          }
        }
        if (column.details !== undefined) details(say, row[column.details] ?? [], td);
        tr.append(td);
      }
      body.append(tr);
    }
    at += ROWS;
    return at < rows.length;
  };
  if (more()) later.push(more);
  return table;
}

const filled = (rows: readonly Item[][][], columns: readonly number[]) => columns.some((i) => rows.some((row) => row[i]?.length));

/** A table of the reader's, its columns as the page orders them; what it has no place for keeps its own. */
function paperTable(say: Say, s: Section, kind: "lines" | "taxes", later: (() => boolean)[]): HTMLElement {
  const t = s.tb!;
  const at = (...names: string[]) => names.map((n) => t.c.indexOf(n)).filter((i) => i >= 0 && filled(t.r, [i]));
  const head = (indices: number[], fallback: string) => (indices.length ? t.c[indices[0]!]! : fallback);
  const rate = at("rate", "vat_rate");
  const category = at("tax_category");
  const wanted: Column[] =
    kind === "lines"
      ? [
          { name: "line-number", head: "line_number", main: at("line_number") },
          { name: "description", head: "description", main: at("description"), details: t.c.indexOf("details") },
          { name: "quantity", head: "quantity", main: at("quantity", "unit") },
          { name: "unit-price", head: "unit_price", main: at("unit_price") },
          { name: "rate", head: head(rate, "tax_category"), main: rate, extra: category },
          { name: "line-amount", head: "amount", main: at("line_amount") },
        ]
      : [
          { name: "category", head: "tax_category", main: category },
          { name: "rate", head: head(rate, "rate"), main: rate },
          { name: "base-amount", head: "base_amount", main: at("base_amount") },
          { name: "tax-amount", head: "tax_amount", main: at("tax_amount") },
        ];
  const taken = new Set(["details", ...wanted.flatMap((c) => [...c.main, ...(c.extra ?? [])]).map((i) => t.c[i]!)]);
  const others: Column[] = t.c.flatMap((name, i) => (taken.has(name) || !filled(t.r, [i]) ? [] : [{ name: name.replace(/_/g, "-"), head: name, main: [i] }]));
  const used = [...wanted, ...others].filter((c) => filled(t.r, [...c.main, ...(c.extra ?? []), ...(c.details === undefined ? [] : [c.details])]));
  if (kind === "taxes" && filled(t.r, at("details"))) used[0] = { ...(used[0] ?? wanted[0]!), details: t.c.indexOf("details") };
  return table(say, say(s.t), kind, t.r, used, later);
}

function files(say: Say, packed: readonly PackedFile[], actions: PageActions): HTMLElement {
  const ul = el("ul", "files");
  for (const file of packed) {
    const li = el("li");
    const name = el("span", "file-name");
    name.append(file.n ? theirs(file.n) : say("unnamed_file"));
    const about = el("span", "file-about");
    if (file.m) about.append(theirs(file.m), ", ");
    about.append(bytesText(say.language, packedSize(file.d)));
    const open = el("button", "button", say("open_file"));
    open.type = "button";
    open.setAttribute("aria-label", `${say("open_file")}: ${sanitize(file.n) || say("unnamed_file")}`);
    open.addEventListener("click", () => actions.openPacked(file, open));
    li.append(name, about, open);
    const { savePacked } = actions;
    if (savePacked) {
      const save = el("button", "button", say("save_file"));
      save.type = "button";
      save.setAttribute("aria-label", `${say("save_file")}: ${sanitize(file.n) || say("unnamed_file")}`);
      save.addEventListener("click", () => savePacked(file, save));
      li.append(save);
    }
    ul.append(li);
  }
  return ul;
}

/** Sections of one title together, in the order the titles first come. */
function byTitle(all: readonly Section[]): [string, Section[]][] {
  const out = new Map<string, Section[]>();
  for (const s of all) {
    const same = out.get(s.t);
    if (same) same.push(s);
    else out.set(s.t, [s]);
  }
  return [...out];
}

/** The values, files and subsections of one section. */
function entry(say: Say, s: Section, level: number, actions: PageActions): HTMLElement {
  const out = el("div", "entry");
  if (s.i.length) out.append(list(say, s.i, "labelled"));
  if (s.f.length) out.append(files(say, s.f, actions));
  for (const sub of s.s.filter((x) => !x.t)) out.append(entry(say, sub, level, actions));
  for (const [title, all] of byTitle(s.s.filter((x) => x.t))) out.append(group(say, title, all, level + 1, actions));
  return out;
}

function group(say: Say, title: string, all: readonly Section[], level: number, actions: PageActions): HTMLElement {
  const out = el("section", "group");
  out.dataset.section = title;
  out.append(heading(level, say(title), "label"), ...all.map((s) => entry(say, s, level, actions)));
  return out;
}

/** A part of the page under a heading of its own, or nothing when it is empty. */
function part(say: Say, title: string, level: number, className: string, content: (HTMLElement | null)[]): HTMLElement[] {
  const some = content.filter((c): c is HTMLElement => c !== null);
  if (!some.length) return [];
  const out = el("section", `part ${className}`);
  out.append(heading(level, say(title), "title"), ...some);
  return [out];
}

/** Allowances, charges, withholdings: what each is, and its amount. */
function adjustments(say: Say, all: readonly Section[], level: number): HTMLElement[] {
  return byTitle(all).flatMap(([title, sections]) => {
    const ul = el("ul", "adjustments");
    for (const s of sections) {
      const items = deep(s);
      const li = el("li");
      li.append(list(say, items.filter((i) => i.l !== "amount"), "inline"));
      const amounts = items.filter((i) => i.l === "amount");
      if (amounts.length) li.append(list(say, amounts, "amounts"));
      ul.append(li);
    }
    return part(say, title, level, "adjusted", [ul]);
  });
}

/** The tax of each rate, as rows under the totals. */
function rateRows(say: Say, taxTables: readonly Section[]): HTMLElement[] {
  return taxTables.flatMap(({ tb }) => {
    const column = (...names: string[]) => tb!.c.findIndex((c) => names.includes(c));
    const rate = column("rate", "vat_rate");
    const category = column("tax_category");
    const amount = column("tax_amount");
    return tb!.r.flatMap((row) =>
      (row[amount] ?? []).map((item) => {
        const label = document.createDocumentFragment();
        label.append(say("tax_amount"));
        for (const r of row[rate] ?? []) label.append(" ", theirs(r.v), " %");
        for (const c of (row[category] ?? []).filter((c) => c.v !== "S")) label.append(" · ", value(say, c));
        const out = pair(say, item, label);
        out.classList.add("exav-viewer-invoice-rate");
        return out;
      }),
    );
  });
}

/** Without a total of the file's, the rates are only in their table. */
function totals(say: Say, items: readonly Item[], rates: HTMLElement[]): HTMLElement | null {
  if (!items.length) return null;
  const rank = (label: string) => {
    const at = TOTAL_ORDER.indexOf(label);
    return at < 0 ? TOTAL_ORDER.length - 1.5 : at;
  };
  const sorted = [...items].sort((a, b) => rank(a.l) - rank(b.l));
  // The rates follow the file's tax total, as its parts.
  const after = sorted.findIndex((i) => rank(i.l) > rank("tax_total"));
  const rows = sorted.map((i) => {
    const row = pair(say, i);
    row.dataset.total = i.l;
    return row;
  });
  if (items.some((i) => i.l === "tax_total")) for (const rate of rates) rate.classList.add("exav-viewer-invoice-part-of");
  rows.splice(after < 0 ? rows.length : after, 0, ...rates);
  const dl = el("dl", "totals");
  dl.append(...rows);
  return dl;
}

/** The amount at the top: the file's, under the name of its field. */
function hero(say: Say, scope: Scope, items: readonly Item[]): HTMLElement | null {
  let label = HERO.find((l) => items.some((i) => i.l === l));
  let amounts = items.filter((i) => i.l === label);
  if (!label) {
    // A FatturaPA may write no total. Its payment stands for one only when it is not in parts.
    amounts = scope.named.filter((s) => s.t === "payment").flatMap(deep).filter((i) => i.l === "amount");
    if (amounts.length !== 1) return null;
    label = "payment_amount";
  }
  const currency = scope.head.find((i) => i.l === "currency");
  const dl = el("dl", "hero");
  dl.append(el("dt", undefined, say(label)));
  for (const item of amounts) {
    const dd = el("dd");
    dd.append(value(say, item));
    // The invoice's currency, where the amount does not name its own.
    if (currency && !item.a?.some(([name]) => name === "currencyID")) {
      const code = el("span", "currency");
      code.append(theirs(currency.v));
      dd.append(" ", code);
    }
    dl.append(dd);
  }
  return dl;
}

function totalItems(scope: Scope): Item[] {
  return [...scope.named.filter((s) => s.t === "tax_total_section" || s.t === "totals").flatMap((s) => (s.t === "totals" ? deep(s) : s.i)), ...scope.totals];
}

/** The number, the dates and the amount of one invoice. */
function summary(say: Say, scope: Scope): HTMLElement {
  const out = el("div", "summary");
  const dates = [...scope.head];
  if (!dates.some((i) => i.l === "due_date")) {
    const later = scope.named.filter((s) => PAYMENTS.has(s.t)).flatMap(deep);
    const due = later.filter((i) => i.l === "due_date");
    dates.push(...due.filter((d, i) => due.findIndex((o) => o.v === d.v) === i));
  }
  const rank = (i: Item) => {
    const at = META_FIRST.indexOf(i.l);
    return at < 0 ? META_FIRST.length : at;
  };
  out.append(list(say, dates.sort((a, b) => rank(a) - rank(b)), "meta"));
  const amount = hero(say, scope, totalItems(scope));
  if (amount) out.append(amount);
  return out;
}

function parties(say: Say, scope: Scope, level: number, actions: PageActions): HTMLElement[] {
  const all = scope.named.filter((s) => PARTIES.has(s.t));
  const titles = byTitle(all);
  const title = (s: Section) => {
    const same = titles.find((t) => t[0] === s.t)![1];
    return same.length > 1 ? `${say(s.t)} ${say("nth", { n: same.indexOf(s) + 1, total: same.length })}` : say(s.t);
  };
  const main = (s: Section) => s.t === "seller" || s.t === "buyer";
  return [
    ["main", all.filter(main).sort((a, b) => Number(a.t === "buyer") - Number(b.t === "buyer"))],
    ["others", all.filter((s) => !main(s))],
  ].flatMap(([className, sections]) => {
    if (!(sections as Section[]).length) return [];
    const out = el("div", `parties ${className as string}`);
    out.append(...(sections as Section[]).map((s) => party(say, s, title(s), level, actions)));
    return [out];
  });
}

/** Everything of one invoice below its parties. */
function body(say: Say, scope: Scope, level: number, actions: PageActions, later: (() => boolean)[]): HTMLElement[] {
  const out: HTMLElement[] = [];
  const named = (set: Set<string>) => scope.named.filter((s) => set.has(s.t));
  for (const s of scope.named.filter((s) => s.t === "lines")) out.push(paperTable(say, s, "lines", later));
  out.push(...adjustments(say, named(ADJUSTMENTS), level));

  const taxTables = tables(named(TAXES));
  const sums = el("div", "sums");
  for (const s of taxTables) sums.append(paperTable(say, s, "taxes", later));
  const rows = totals(say, totalItems(scope), rateRows(say, taxTables));
  if (rows) {
    const box = el("section", "amounts-box");
    box.append(heading(level, say("totals"), "sr"), rows);
    sums.append(box);
  }
  if (sums.childElementCount) out.push(sums);

  const paid = named(PAYMENTS).map((s) => {
    if (s.t === "payment") return entry(say, s, level, actions);
    return group(say, s.t, [s], level + 1, actions);
  });
  out.push(...part(say, "payment", level, "pay", [scope.pay.length ? list(say, scope.pay, "labelled") : null, ...paid]));

  const notes = scope.notes.map((items) => {
    const note = el("div", "note");
    for (const item of items.filter((i) => i.l === "note")) {
      const p = el("p");
      p.append(value(say, item));
      note.append(p);
    }
    const codes = items.filter((i) => i.l !== "note");
    if (codes.length) note.append(list(say, codes, "inline"));
    return note;
  });
  out.push(...part(say, "notes", level, "notes", notes));

  const rest = byTitle(scope.named.filter((s) => !PLACED.has(s.t))).map(([title, all]) => group(say, title, all, level + 1, actions));
  out.push(
    ...part(say, "order_references", level, "references", [
      scope.other.length ? list(say, scope.other, "labelled") : null,
      scope.files.length ? files(say, scope.files, actions) : null,
      ...rest,
    ]),
  );
  return out;
}

/** The fields set apart, closed until asked for; a printed page has them. */
function more(say: Say, technical: readonly Technical[], level: number): HTMLElement[] {
  if (!technical.length) return [];
  const out = el("section", "part more");
  const toggle = el("button", "more-toggle", say("more_details"));
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", "false");
  const title = heading(level, "");
  title.append(toggle);
  const content = el("div", "more-body");
  content.hidden = true;
  const dl = el("dl", "labelled");
  dl.append(...technical.map(({ from, item }) => pair(say, item, from ? `${say(from)} · ${say(item.l)}` : say(item.l))));
  content.append(dl);
  toggle.addEventListener("click", () => {
    content.hidden = !content.hidden;
    toggle.setAttribute("aria-expanded", String(!content.hidden));
  });
  out.append(title, content);
  return [out];
}

function banners(say: Say, data: Invoice, actions: PageActions): HTMLElement[] {
  const out: HTMLElement[] = [];
  if (data.signed) {
    const p = el("p", "warning", say("signature_not_checked"));
    p.setAttribute("role", "status");
    out.push(p);
  }
  if (!data.wellFormed) {
    const p = el("p", "warning", say("not_well_formed"));
    p.setAttribute("role", "status");
    out.push(p);
  }
  const count = data.unshown.reduce((n, [, c]) => n + c, 0);
  if (count) {
    const box = el("div", "warning");
    box.setAttribute("role", "status");
    const xml = el("button", "button", say("show_xml"));
    xml.type = "button";
    xml.addEventListener("click", () => actions.showXml());
    const details = el("details");
    const names = el("ul");
    for (const [name, c] of data.unshown) {
      const li = el("li");
      li.append(theirs(name), c > 1 ? ` (${c})` : "");
      names.append(li);
    }
    details.append(el("summary", undefined, say("unshown_names")), names);
    box.append(el("p", undefined, say("unshown", { count })), xml, details);
    out.push(box);
  }
  return out;
}

/**
 * Draws the page into `root`. The rows a long table has left are drawn by the
 * functions returned, each some of them, until it answers false.
 */
export function drawPage(root: HTMLElement, data: Invoice, say: Say, actions: PageActions): (() => boolean)[] {
  const later: (() => boolean)[] = [];
  const technical: Technical[] = [];
  const sections = setApart(data.sections, technical);
  // Several invoices in one file (FatturaPA) are each drawn whole, after what they share.
  const several = sections.filter((s) => s.t === "fattura_body");
  const many = several.length > 1;
  const shared = gather(many ? sections.filter((s) => s.t !== "fattura_body") : sections);

  const article = el("article", "page");
  article.lang = say.language;
  const head = el("header", "head");
  const top = el("div", "top");
  const xml = el("button", "button", say("show_xml"));
  xml.type = "button";
  xml.addEventListener("click", () => actions.showXml());
  top.append(el("h1", undefined, say(data.title)), xml);
  head.append(top);
  if (!many) head.append(summary(say, shared));
  article.append(head, el("p", "legal", say("legal")), ...banners(say, data, actions), ...parties(say, shared, 2, actions));
  if (many) {
    // What the invoices share and is not a party: who issued the file, mostly.
    if (shared.head.length) article.append(list(say, shared.head, "labelled"));
    article.append(...body(say, shared, 2, actions, later));
    several.forEach((s, i) => {
      const scope = gather([s]);
      const one = el("section", "one");
      const credit = scope.head.some((x) => x.l === "document_type" && /^TD0[48]$/.test(x.v));
      one.append(heading(2, `${say(credit ? "credit_note" : "fattura_body")} ${say("nth", { n: i + 1, total: several.length })}`, "one-title"),summary(say, scope), ...parties(say, scope, 3, actions), ...body(say, scope, 3, actions, later));
      article.append(one);
    });
  } else {
    article.append(...body(say, shared, 2, actions, later));
  }
  article.append(...more(say, technical, 2));
  root.replaceChildren(article);
  return later;
}
