import { HIDDEN_CLASS } from "./hidden.generated.js";

/**
 * What a name from the document may not show as itself: C0 and C1 controls,
 * DEL, the line and paragraph separators, and the bidirectional marks,
 * embeddings, overrides and isolates (CVE-2021-42574), as exav-unpack's names.
 */
const HIDDEN = new RegExp(`[${HIDDEN_CLASS}]`, "gu");

/**
 * `s` with each character of `HIDDEN` as U+FFFD: a name the viewer shows
 * (an archive member, a sheet, a layer, a section...) reads in the order it
 * is stored.
 */
export function shownName(s: string): string {
  return s.replace(HIDDEN, "\u{fffd}");
}

/** `shownName` for a text of several lines, which stay, as its tabs do. */
export function shownPassage(s: string): string {
  return s.replace(HIDDEN, (c) => (c === "\n" || c === "\t" ? c : "\u{fffd}"));
}

/** Longest string taken from a document or the frame where it is drawn or sent: a layer name, an outline title, a property value. */
export const MAX_TEXT = 1024;

/** `s` cut to `max` UTF-16 units with an ellipsis, not inside a surrogate pair. */
export function clipText(s: string, max: number): string {
  if (s.length <= max) return s;
  const cut = s.slice(0, max - 1);
  return /[\uD800-\uDBFF]$/.test(cut) ? `${cut.slice(0, -1)}…` : `${cut}…`;
}

/** A text of a document as it is drawn: cut to `MAX_TEXT`, and with what may not show as itself (`shownName`) replaced. */
export function shownText(s: string): string {
  return shownName(clipText(s, MAX_TEXT));
}
