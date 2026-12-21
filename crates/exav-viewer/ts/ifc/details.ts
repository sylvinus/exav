import type { ElementDetails } from "../core/types.js";
import type { ElementProperties, ModelAnswer, PropertiesRequest } from "../model/engine.js";

/** What the engine says of an element, as the selection carries it; "unavailable" for no answer. */
export function detailsOf(answer: ElementProperties | null | undefined): ElementDetails | "unavailable" {
  if (!answer) return "unavailable";
  return {
    type: answer.type && { class: answer.type.class, name: answer.type.name },
    materials: answer.materials,
    sets: answer.sets.map((s) => ({ name: s.name, quantities: s.quantities, fromType: s.fromType, items: s.items })),
    truncated: answer.truncated,
  };
}

/**
 * Asks the engine what the file says of an element (the id of the elements of
 * the model's meta), and hands it to `show` when it comes, as `detailsOf`
 * makes it: "unavailable" when the engine cannot answer (it stopped, trapped,
 * took longer than `timeoutMs`, or has no file). Nothing is shown for an
 * answer that is no longer wanted: `current` says whether the element is still
 * the one tapped and the session still open.
 */
export async function followDetails(o: {
  engine: { call(request: PropertiesRequest, transfer: Transferable[], timeoutMs: number): Promise<ModelAnswer> };
  id: number;
  maxBytes: number;
  timeoutMs: number;
  current: () => boolean;
  show: (details: ElementDetails | "unavailable") => void;
}): Promise<void> {
  let found: ElementDetails | "unavailable" = "unavailable";
  try {
    const answer = await o.engine.call({ kind: "ifc", properties: o.id, maxBytes: o.maxBytes }, [], o.timeoutMs);
    if ("properties" in answer) found = detailsOf(answer.properties);
  } catch {
    // Stopped, trapped or too slow: the details are not available.
  }
  if (o.current()) o.show(found);
}
