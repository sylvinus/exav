/**
 * Which arrow keys a focused canvas (a model, an IFC model, a drawing) takes
 * to move its view. "all": the four, and the page does not see them (the
 * default). "vertical": Up and Down only; Left and Right without Shift pass
 * to the page, where a `ViewerDialog` uses them for previous and next. Shift
 * and an arrow, `+`, `-` and `0` stay with the canvas in both.
 */
export const ARROW_KEYS = ["all", "vertical"] as const;
export type ArrowKeys = (typeof ARROW_KEYS)[number];

/** Whether the platform's "find" modifier is Command, not Control. */
export const usesMetaKey = (platform = typeof navigator === "undefined" ? "" : navigator.platform): boolean => /Mac|iPhone|iPad|iPod/.test(platform);

/**
 * Ctrl+F, or Cmd+F on a Mac, and nothing else held: the browser's find.
 * `code` covers a keyboard layout that types no Latin letter there.
 */
export function isFindKey(e: Pick<KeyboardEvent, "key" | "code" | "ctrlKey" | "metaKey" | "altKey" | "shiftKey">, meta = usesMetaKey()): boolean {
  if (e.altKey || e.shiftKey || (meta ? !e.metaKey || e.ctrlKey : !e.ctrlKey || e.metaKey)) return false;
  return e.key === "f" || e.key === "F" || (e.code === "KeyF" && !/^[a-z]$/i.test(e.key));
}

/** Whether a canvas set to `arrowKeys` leaves this key press to the page. */
export function leavesToPage(arrowKeys: ArrowKeys | undefined, e: Pick<KeyboardEvent, "key" | "shiftKey">): boolean {
  return arrowKeys === "vertical" && !e.shiftKey && (e.key === "ArrowLeft" || e.key === "ArrowRight");
}
