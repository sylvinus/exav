/**
 * The layers of a PDF as the `layers` controller of the drawings: the file's own
 * list, with its headings, nesting, locked layers and exclusive sets.
 */
import { writable } from "../core/store.js";
import type { LayerItem, LayersController } from "../core/types.js";
import type { PdfLayers } from "./engine.js";

export interface PdfLayerList {
  controller: LayersController;
  /** The layers of the document shown, as the file has them on; null for none. */
  load(data: PdfLayers | null): void;
}

/** `apply` hears the ids of the layers off, each time the person switches one. */
export function createLayers(apply: (off: string[]) => void): PdfLayerList {
  const store = writable<{ kind: "layers"; items: readonly LayerItem[] }>({ kind: "layers", items: [] });
  let data: PdfLayers | null = null;
  let on: boolean[] = [];

  const items = (): LayerItem[] => {
    if (!data) return [];
    const { layers } = data;
    // A file with no list shows all its layers.
    const order = data.order.length ? data.order : layers.map((_, layer) => ({ level: 0, layer }));
    const listed = new Set<number>();
    const out: LayerItem[] = [];
    order.forEach((entry, n) => {
      if (!("layer" in entry)) {
        out.push({ id: `h${n}`, name: entry.label, color: "", visible: true, level: entry.level, heading: true });
        return;
      }
      const layer = layers[entry.layer];
      // Named twice, it is listed once: an id names one box.
      if (!layer || listed.has(entry.layer)) return;
      listed.add(entry.layer);
      out.push({ id: layer.id, name: layer.name, color: "", visible: on[entry.layer]!, level: entry.level, ...(layer.locked && { locked: true }) });
    });
    return out;
  };

  const publish = () => store.set({ kind: "layers", items: items() });

  /** The exclusive sets each layer is in. */
  const sets = new Map<number, (readonly number[])[]>();
  const setsOf = (at: number) => sets.get(at) ?? [];

  /** Whether the layer at `at` could be turned on, or off; done when it could. */
  const turn = (at: number, visible: boolean): boolean => {
    const { layers } = data!;
    if (layers[at]!.locked || on[at] === visible) return false;
    if (visible) {
      if (setsOf(at).some((set) => set.some((other) => on[other] && layers[other]?.locked))) return false;
      for (const set of setsOf(at)) for (const other of set) on[other] = false;
    }
    on[at] = visible;
    return true;
  };

  const changed = () => {
    apply(data!.layers.flatMap((layer, i) => (on[i] ? [] : [layer.id])));
    publish();
  };

  return {
    controller: {
      get: store.get,
      subscribe: store.subscribe,
      setVisible(id, visible) {
        const at = data ? data.layers.findIndex((l) => l.id === id) : -1;
        if (at >= 0 && turn(at, visible)) changed();
        else publish();
      },
      setAll(visible) {
        if (!data) return;
        let any = false;
        data.layers.forEach((layer, at) => {
          if (layer.locked || on[at] === visible) return;
          // Of an exclusive set, the one already on stays, else the first is taken.
          if (visible && setsOf(at).some((set) => set.some((other) => on[other]))) return;
          any = turn(at, visible) || any;
        });
        if (any) changed();
        else publish();
      },
    },
    load(next) {
      data = next;
      on = next ? next.layers.map((l) => l.view === true) : [];
      sets.clear();
      for (const set of next?.radioGroups ?? []) {
        for (const at of new Set(set)) {
          const others = sets.get(at);
          if (others) others.push(set);
          else sets.set(at, [set]);
        }
      }
      publish();
    },
  };
}
