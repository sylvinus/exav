/**
 * The worker of one Word or PowerPoint file. It answers `open` with `wants`,
 * takes the fonts, lays out, and from there runs the PDF view's queue.
 */
import type { FromWorker, ToWorker } from "../../pdf/exav/protocol.js";
import { createScheduler, isTrap, type Scheduler } from "../../pdf/exav/scheduler.js";
import { deviceGlyphs } from "./device-fonts.js";
import { asPdfModule, type PagesModule } from "./module.js";

export interface WorkerScope {
  postMessage(message: FromWorker, transfer?: Transferable[]): void;
  onmessage: ((event: MessageEvent<ToWorker>) => void) | null;
}

export function servePages(office: PagesModule, init: () => Promise<unknown>, scope: WorkerScope, defer: (step: () => void) => void): void {
  const loading = init().then(
    () => {
      scope.postMessage({ type: "loaded" });
      return true;
    },
    (error: unknown) => {
      scope.postMessage({ type: "unavailable", message: String(error) });
      return false;
    },
  );
  let scheduler: Scheduler | null = null;
  let data: Uint8Array | null = null;
  let early: number | undefined;
  let cut: "exact" | "near" | undefined;

  const fail = (error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    if (message === "password" || message === "wrong-password") scope.postMessage({ type: "password", wrong: message === "wrong-password" });
    else scope.postMessage(isTrap(error) ? { type: "trapped", id: null, message } : { type: "open-failed", message });
  };

  const open = (password?: string) => {
    try {
      let needs = early === undefined ? undefined : office.openEarly?.(data!, password, early);
      cut = needs === undefined ? undefined : (JSON.parse(needs) as { early: "exact" | "near" }).early;
      // A file that cannot be cut is opened whole, in this worker.
      needs ??= office.open(data!, password);
      data = null;
      scope.postMessage({ type: "wants", needs });
    } catch (error) {
      fail(error);
    }
  };

  const layout = () => {
    try {
      deviceGlyphs(office);
      const laid = JSON.parse(office.layout()) as { pages: number; gaps: string[]; notes?: string[]; comments?: "all" | "cut" };
      const sizes = new Float64Array(laid.pages * 2);
      for (let page = 0; page < laid.pages; page++) sizes.set(office.pageSize(page), page * 2);
      scheduler = createScheduler(asPdfModule(office), { post: (message, transfer) => scope.postMessage(message, transfer), defer });
      scope.postMessage({ type: "opened", pages: laid.pages, sizes, warnings: laid.gaps, complete: cut === undefined, ...(cut && { early: cut }), ...(laid.notes && { speakerNotes: laid.notes }), ...(laid.comments && { comments: laid.comments }) }, [sizes.buffer]);
    } catch (error) {
      fail(error);
    }
  };

  scope.onmessage = (event) => {
    const m = event.data;
    void loading.then((ready) => {
      if (!ready) return;
      try {
        if (m.type === "open" && m.office) {
          const [regular, bold, italic, boldItalic, sheet] = m.office.fallback.map((b) => new Uint8Array(b));
          office.setFallback(regular!, bold!, italic!, boldItalic!, sheet!);
          office.setLimits(...(m.office.limits as Parameters<PagesModule["setLimits"]>));
          data = new Uint8Array(m.data);
          early = m.office.early;
          open();
        } else if (m.type === "password") open(m.password);
        else if (m.type === "office-fonts") {
          for (const f of m.fonts) {
            try {
              office.addFont(f.family, f.bold, f.italic, new Uint8Array(f.data));
            } catch (error) {
              if (isTrap(error)) throw error;
              console.warn("office: a font was not taken", f.family, error);
            }
          }
          layout();
        } else if (m.type === "cancel") scheduler?.cancel(m.id);
        else if (m.type === "rank") scheduler?.setRank(m.id, m.rank);
        else if ("id" in m && "rank" in m) scheduler?.add(m);
      } catch (error) {
        if (!isTrap(error)) throw error;
        scope.postMessage({ type: "trapped", id: null, message: error.message });
      }
    });
  };
}
