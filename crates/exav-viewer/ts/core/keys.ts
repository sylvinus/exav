/**
 * Which arrow keys a focused canvas (a model, an IFC model, a drawing) takes
 * to move its view. "all": the four, and the page does not see them (the
 * default). "vertical": Up and Down only; Left and Right without Shift pass
 * to the page, where a `ViewerDialog` uses them for previous and next. Shift
 * and an arrow, `+`, `-` and `0` stay with the canvas in both.
 */
export const ARROW_KEYS = ["all", "vertical"] as const;
export type ArrowKeys = (typeof ARROW_KEYS)[number];

/** Whether a canvas set to `arrowKeys` leaves this key press to the page. */
export function leavesToPage(arrowKeys: ArrowKeys | undefined, e: Pick<KeyboardEvent, "key" | "shiftKey">): boolean {
  return arrowKeys === "vertical" && !e.shiftKey && (e.key === "ArrowLeft" || e.key === "ArrowRight");
}
