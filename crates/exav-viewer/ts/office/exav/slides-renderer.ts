/** A presentation, one slide at a time, fitted to the view. */
import { createHighlights } from "../../core/highlights.js";
import { onGround, planRect } from "../../core/pictures.js";
import { createPictures } from "../../core/raster.js";
import { writable } from "../../core/store.js";
import type { PlacedHighlight, RenderContext, Renderer, Viewport, Warning } from "../../core/types.js";
import { followTarget } from "../../frame/protocol.js";
import type { LoadedPdf, PageArea } from "../../pdf/engine.js";
import { createFind, union, type FindMark, type FindMatches } from "../../pdf/find.js";
import { searchOrder } from "../../pdf/renderer.js";
import { createTextEnds } from "../../pdf/text-end.js";
import { createDeckWorker, createOfficeEngine } from "./engine.js";
import type { OfficeViewOptions } from "./options.js";
import { askPassword } from "./password.js";

export const slidesRenderer: Renderer<OfficeViewOptions> = {
  async mount(host: HTMLElement, ctx: RenderContext<OfficeViewOptions>) {
    ctx.status({ phase: "loading" });
    const o = ctx.options;
    let lost = false;
    const engine = createOfficeEngine(createDeckWorker, o, false, undefined, (cause) => {
      lost = true;
      console.warn("office: the presentation engine stopped", cause);
      ctx.status({ phase: "error", error: { code: "office", cause } });
    });
    const doc: LoadedPdf = await engine.open({ data: await ctx.source.bytes() }, ctx.signal, askPassword(ctx));
    let sizes: { width: number; height: number }[];
    try {
      sizes = await Promise.all(Array.from({ length: doc.numPages }, (_, i) => doc.pageSize(i + 1)));
      ctx.signal.throwIfAborted();
    } catch (error) {
      doc.destroy();
      throw error;
    }

    const el = <K extends keyof HTMLElementTagNameMap>(tag: K, className: string) => Object.assign(document.createElement(tag), { className });
    const root = el("div", "exav-viewer-slides");
    root.tabIndex = 0;
    root.setAttribute("role", "region");
    root.setAttribute("aria-label", ctx.file.name);
    const stage = el("div", "exav-viewer-slides-stage");
    const slide = el("div", "exav-viewer-pdf-page exav-viewer-slides-slide");
    const canvas = el("canvas", "exav-viewer-pdf-bitmap");
    const text = el("div", "exav-viewer-pdf-text");
    const marks = el("div", "exav-viewer-highlights");
    const links = el("div", "exav-viewer-pdf-links");
    slide.append(canvas, marks, text, links);
    stage.append(slide);
    root.append(stage);
    host.append(root);
    const textEnds = createTextEnds(stage);

    let current = 1;
    let task: { cancel(): void } | null = null;
    let found: { matches: FindMatches; current: FindMark | null } = { matches: new Map(), current: null };
    let highlighted: { items: readonly PlacedHighlight[]; current: string | null } = { items: [], current: null };
    let destroyed = false;
    const at = (page: number) => ({ unit: "slide" as const, current: page, total: doc.numPages, ...(doc.speakerNotes?.[page - 1] && { notes: doc.speakerNotes[page - 1]! }) });
    const pages = writable(at(1));
    const viewport = writable<Viewport | null>(null);
    const fail = (error: unknown) => {
      if (destroyed || lost) return;
      console.warn("office: a slide could not be drawn", error);
      // The others may still be drawn.
      ctx.status({ phase: "ready", partial: true });
    };

    const drawMarks = () => {
      const box = (className: string, r: PageArea) => {
        const b = el("div", className);
        Object.assign(b.style, { left: `${r.x * 100}%`, top: `${r.y * 100}%`, width: `${r.width * 100}%`, height: `${r.height * 100}%` });
        return b;
      };
      const boxes: HTMLElement[] = [];
      for (const item of highlighted.items) {
        if (item.state !== "shown" || item.page !== current) continue;
        for (const r of item.rects) boxes.push(box("exav-viewer-highlight-box", r));
      }
      (found.matches.get(current) ?? []).forEach((match, index) => {
        const on = found.current?.page === current && found.current.index === index;
        for (const r of match) boxes.push(box(on ? "exav-viewer-find-box exav-viewer-slides-current" : "exav-viewer-find-box", r));
      });
      marks.replaceChildren(...boxes);
    };

    const place = () => {
      const size = sizes[current - 1];
      if (!size || !stage.clientWidth) return 0;
      const width = Math.floor(Math.min(stage.clientWidth, (stage.clientHeight * size.width) / size.height));
      slide.style.width = `${width}px`;
      slide.style.height = `${(width * size.height) / size.width}px`;
      slide.style.setProperty("--scale-factor", String(width / size.width));
      return width;
    };

    const draw = () => {
      const width = place();
      if (width) void doc.renderPageTo(canvas, current, width).catch(fail);
    };

    const show = (page: number) => {
      if (page < 1 || page > doc.numPages || destroyed) return;
      current = page;
      task?.cancel();
      doc.cancelRender(canvas);
      // Nothing of the slide before stays under the new one's text.
      canvas.width = 0;
      text.replaceChildren();
      links.replaceChildren();
      draw();
      drawMarks();
      const layer = doc.textLayer(page, text);
      task = layer;
      layer.done.then(() => {
        if (task === layer && !destroyed) textEnds.add(text);
      }).catch((error: unknown) => {
        if ((error as Error).name !== "AbortError") console.warn("office: a slide's text could not be read", error);
      });
      void doc.links(page).then((list) => {
        // `task`, not the page: gone from and come back to, it is asked twice.
        if (destroyed || task !== layer) return;
        for (const link of list) {
          for (const r of link.areas) {
            const a = el("a", "exav-viewer-pdf-link");
            Object.assign(a.style, { left: `${r.x * 100}%`, top: `${r.y * 100}%`, width: `${r.width * 100}%`, height: `${r.height * 100}%` });
            const url = "url" in link ? followTarget(link.url) : null;
            a.href = url ?? "#";
            if (url) {
              a.rel = "noopener noreferrer";
              a.setAttribute("aria-label", url);
            }
            // By script: the frame hands `window.open` to the host, not a link followed.
            a.addEventListener("click", (e) => {
              e.preventDefault();
              if (url) window.open(url, "_blank", "noopener,noreferrer");
              else if ("dest" in link) void doc.destination(link.dest).then((d) => d && show(d.pageNumber));
              else if ("action" in link) show({ next: page + 1, prev: page - 1, first: 1, last: doc.numPages }[link.action]);
            });
            links.append(a);
          }
        }
      }, (error: unknown) => {
        if (!destroyed) console.warn("office: a slide's links could not be read", error);
      });
      pages.set(at(page));
      viewport.set({ space: "page", page, region: { x: 0, y: 0, width: 1, height: 1 } });
    };

    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const to = { ArrowRight: current + 1, ArrowDown: current + 1, PageDown: current + 1, ArrowLeft: current - 1, ArrowUp: current - 1, PageUp: current - 1, Home: 1, End: doc.numPages }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      show(to);
    };
    root.addEventListener("keydown", onKey);
    const observer = typeof ResizeObserver === "function" ? new ResizeObserver(draw) : null;
    observer?.observe(stage);

    const reveal = (page: number) => {
      if (page !== current) show(page);
      else drawMarks();
    };
    const find = createFind(
      {
        order: () => searchOrder(current, doc.numPages),
        findOnPage: (page, query, signal) => doc.findOnPage!(page, query, signal),
        mark: (matches, at) => {
          found = { matches, current: at };
          drawMarks();
        },
        reveal,
      },
      o.maxFindHits ?? 10_000,
    );
    const highlights = createHighlights(
      {
        pageCount: () => doc.numPages,
        async locate(h, signal) {
          for (const page of searchOrder(h.page, doc.numPages)) {
            if (signal.aborted) return null;
            const rects = await doc.findText(page, h.text).catch(() => null);
            if (rects) return { page, rects };
          }
          return null;
        },
        draw(items, at) {
          highlighted = { items, current: at };
          drawMarks();
        },
        reveal: (item) => item.page !== null && reveal(item.page),
      },
      ctx.file.highlights,
      ctx.file.focusHighlight,
    );
    const { controller: pictures } = createPictures({
      count: doc.numPages,
      space: "page",
      paper: sizes.map((s) => [s.width, s.height] as const),
      async raster(page, options) {
        const size = sizes[page - 1]!;
        const plan = onGround(planRect(options, { x: 0, y: 0, width: 1, height: 1 }, { x: size.width, y: size.height }, { x: 0, y: 0, width: 1, height: 1 }));
        const bitmap = await doc.renderPageRegion(page, {
          width: plan.width,
          height: plan.height,
          region: plan.region,
          background: plan.background,
          signal: options.signal,
          priority: page === current ? "screen" : "thumbnail",
        });
        return { bitmap, width: plan.width, height: plan.height, page, space: "page", region: plan.region };
      },
    });
    const warnings = writable<readonly Warning[]>(doc.warnings?.get() ?? []);
    const unfollow = doc.warnings?.subscribe((list) => warnings.set(list));

    show(1);
    ctx.status({ phase: "ready" });
    return {
      controllers: {
        pages: { get: pages.get, subscribe: pages.subscribe, goTo: show, next: async () => show(current + 1), prev: async () => show(current - 1) },
        pictures,
        viewport: { get: viewport.get, subscribe: viewport.subscribe },
        find: find.controller,
        highlights: highlights.controller,
        warnings,
      },
      resize: draw,
      destroy() {
        destroyed = true;
        unfollow?.();
        observer?.disconnect();
        textEnds.destroy();
        task?.cancel();
        find.destroy();
        highlights.destroy();
        doc.cancelRender(canvas);
        doc.destroy();
        root.remove();
      },
    };
  },
};
