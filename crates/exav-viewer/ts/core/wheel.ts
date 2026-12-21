/**
 * What a plain wheel or two-finger scroll does on a canvas (a model, an IFC
 * model, a drawing), as the image plugin's `wheel` option says it for a
 * picture. "zoom": zooms about the pointer, and the page does not scroll (the
 * default). "pan": moves the view, as a document reader scrolls. "page":
 * nothing, so the page scrolls. With Ctrl or ⌘ the wheel is a trackpad pinch
 * in Chrome and Firefox and zooms whatever the value is.
 */
export const WHEELS = ["zoom", "pan", "page"] as const;
export type CanvasWheel = (typeof WHEELS)[number];

/** What a canvas set to `wheel` does with this wheel event. */
export function wheelDoes(wheel: CanvasWheel | undefined, e: Pick<WheelEvent, "ctrlKey" | "metaKey">): CanvasWheel {
  return e.ctrlKey || e.metaKey ? "zoom" : (wheel ?? "zoom");
}

/** A wheel event's movement in CSS pixels; a line (Firefox) counts 16 and a page `pageHeight`. */
export function wheelPixels(e: Pick<WheelEvent, "deltaX" | "deltaY" | "deltaMode">, pageHeight: number): { dx: number; dy: number } {
  const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? pageHeight : 1;
  return { dx: e.deltaX * unit, dy: e.deltaY * unit };
}
