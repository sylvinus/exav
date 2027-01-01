import { createHighlights } from "../core/highlights.js";
import { onGround, planRect } from "../core/pictures.js";
import { createPictures } from "../core/raster.js";
import { writable } from "../core/store.js";
import type { Controllers, FileSource, RasterRect, RenderContext, Renderer, SourceReader, Warning } from "../core/types.js";
import { createAttachments, DEFAULT_MAX_ATTACHMENT_BYTES, type Attachments } from "./attachments.js";
import { DEFAULT_MAX_ATTACHMENTS } from "./files.js";
import { PdfEngineError, type AskPassword, type LoadedPdf, type PdfEngine } from "./engine.js";
import { createFind, union, type Find } from "./find.js";
import type { PdfOptions } from "./index.js";
import { createLayers } from "./layers.js";
import { loadEngine } from "./load.js";
import { createComments, DEFAULT_MAX_COMMENTS, type Comments } from "../comments/comments.js";
import { createReader, READER_DEFAULTS } from "./reader.js";

/** The pages a quote is looked for on: `page` first, then the nearest ones; from the first without one. */
export function searchOrder(page: number | undefined, total: number): number[] {
  const start = Number.isSafeInteger(page) && page! >= 1 && page! <= total ? page! : 1;
  const out = [start];
  for (let d = 1; out.length < total; d++) {
    if (start + d <= total) out.push(start + d);
    if (start - d >= 1) out.push(start - d);
  }
  return out;
}

/** `maxFindHits` when the plugin gives none, as for drawings. */
const DEFAULT_MAX_FIND_HITS = 10_000;

/**
 * The view of a document of pages: PDFs, and Word files through `engineFor`.
 * `errorCode`: of the status when a page cannot be drawn.
 */
export function pagesRenderer<O extends PdfOptions>(engineFor: (ctx: RenderContext<O>) => Promise<PdfEngine> | PdfEngine, errorCode: "pdf" | "office"): Renderer<O> {
  const mount: Renderer<O>["mount"] = async (host, ctx) => {
    ctx.status({ phase: "loading" });
    const engine = await engineFor(ctx);
    const fail = (error: unknown) => {
      console.warn("pdf: a read failed", error);
      ctx.status({ phase: "error", error: { code: errorCode, cause: error } });
    };
    const o = ctx.options;
    const limits = { maxDepth: o.outlineMaxDepth ?? 3, maxEntries: o.outlineMaxEntries ?? 200 };

    /** Asks for the password by the status `password`, until `signal` aborts. */
    const ask =
      (signal: AbortSignal): AskPassword =>
      (wrong) =>
        new Promise<string>((resolve, reject) => {
          const stop = () => reject(new DOMException("aborted", "AbortError"));
          if (signal.aborted) return stop();
          signal.addEventListener("abort", stop, { once: true });
          let given = false;
          ctx.status({
            phase: "password",
            ...(wrong && { wrong }),
            reply(password) {
              if (given || signal.aborted) return;
              given = true;
              signal.removeEventListener("abort", stop);
              ctx.status({ phase: "loading", step: "read" });
              resolve(password);
            },
          });
        });

    /** A document opened from `given`, with its pages' sizes, read for the reader. */
    const read = async (given: FileSource | null, reader: SourceReader, signal: AbortSignal) => {
      // A URL is read by the engine itself (with range requests where the
      // server answers them); anything else is read whole,
      // and so is a URL with `init` (headers, credentials), which the engine's
      // own fetch would not send. A source read by ranges is read as the engine asks.
      // An Office file is read whole.
      const byParts = errorCode === "pdf";
      const streamed = byParts && !!given && "url" in given && !given.init;
      const source =
        byParts && given && "ranges" in given ? { ranges: given.ranges, onError: fail } : streamed ? { url: await reader.url() } : { data: await reader.bytes() };
      if (reader === ctx.source) ctx.status({ phase: "loading", step: "read" });
      const doc = await engine.open(source, signal, ask(signal));
      const wanted = () => {
        if (signal.aborted) throw new DOMException("aborted", "AbortError");
      };
      try {
        wanted();
        const sizes = await Promise.all(Array.from({ length: doc.numPages }, (_, i) => doc.pageSize(i + 1)));
        wanted();
        return { doc, sizes, shown: { ...doc, outline: () => doc.outline(limits) } as LoadedPdf };
      } catch (error) {
        // No longer wanted, or a damaged page: the document must not stay open in the engine.
        doc.destroy();
        throw error;
      }
    };

    let current: Awaited<ReturnType<typeof read>>;
    try {
      current = await read(ctx.file.source, ctx.source, ctx.signal);
    } catch (error) {
      if (!(error instanceof PdfEngineError)) throw error;
      // The engine cannot run: said, and nothing is shown.
      console.warn("pdf: the engine cannot run", error);
      ctx.status({ phase: "error", error: { code: "pdf_engine", cause: error } });
      return { controllers: {}, destroy() {} };
    }
    // What the engine could not show of the current document, for an engine that says.
    const warnings = current.doc.warnings && writable<readonly Warning[]>([]);
    // Where the engine reports comments and they are not turned off. Of an Office
    // file it does only when it has some, which another shown in its place may.
    const withComments = o.comments !== false && (errorCode === "office" || !!current.doc.comments);
    let comments: Comments | undefined;
    let unfollow: (() => void)[] = [];
    const follow = () => {
      for (const stop of unfollow.splice(0)) stop();
      const said = current.doc.warnings;
      const inParts = current.doc.inParts;
      if (said) unfollow.push(said.subscribe((list) => warnings?.set(list)));
      if (inParts) unfollow.push(inParts.subscribe(() => comments?.update()));
      warnings?.set(said?.get() ?? []);
    };
    follow();
    // Where the engine can switch layers. Set below, once there is something to redraw.
    let layersChanged = () => {};
    const layers = current.doc.layers
      ? createLayers((off) => {
          current.doc.setLayers!(off);
          layersChanged();
        })
      : undefined;
    /** The layers of the current document, read after its pages and never in their way. */
    const loadLayers = () => {
      const of = current.doc;
      void of.layers?.().then((data) => {
        if (of === current.doc) layers?.load(data);
      });
    };
    // Created below, once there are controllers to publish with it.
    let attachments: Attachments | undefined;
    const maxAttachments = o.maxAttachments ?? DEFAULT_MAX_ATTACHMENTS;
    /** The files of the current document: asked before its pages are read, which adds those of their annotations. */
    const filesOf = () => (o.attachments === false ? undefined : current.doc.files?.(maxAttachments));
    const firstFiles = filesOf();
    const reader = createReader(
      host,
      current.shown,
      current.sizes,
      {
        ...READER_DEFAULTS,
        name: ctx.file.name,
        ...(o.minZoom !== undefined && { minZoom: o.minZoom }),
        ...(o.maxZoom !== undefined && { maxZoom: o.maxZoom }),
        ...(o.drag !== undefined && { drag: o.drag }),
        ...(o.prerenderMargin !== undefined && { prerenderMargin: o.prerenderMargin }),
        ...(o.pageMaxPixels !== undefined && { pageMaxPixels: o.pageMaxPixels }),
        ...(o.detailMaxPixels !== undefined && { detailMaxPixels: o.detailMaxPixels }),
        ...(withComments && { comments: { opened: (id: string | null) => comments?.opened(id), max: o.maxComments ?? DEFAULT_MAX_COMMENTS, hidden: errorCode === "office" } }),
      },
      (error) => {
        console.warn("pdf: could not render a page", error);
        ctx.status({ phase: "error", error: { code: errorCode, cause: error } });
      },
    );
    /** Each page's size in points, where pages can be drawn for paper. */
    const paper = () => (current.doc.printUse || errorCode === "office" ? current.sizes.map((s) => [s.width, s.height] as const) : undefined);
    const { controller: pictures, state: count } = createPictures({
      count: current.doc.numPages,
      space: "page",
      paper: paper(),
      async raster(page, options) {
        const { doc, sizes } = current;
        const size = sizes[page - 1]!;
        const view = reader.viewport.get();
        const here = view && view.space === "page" && view.page === page ? (view.region as RasterRect) : null;
        const plan = planRect(options, { x: 0, y: 0, width: 1, height: 1 }, { x: size.width, y: size.height }, here);
        if (errorCode === "office") onGround(plan);
        try {
          const bitmap = await doc.renderPageRegion(page, {
            width: plan.width,
            height: plan.height,
            region: plan.region,
            background: plan.background === "transparent" ? "rgba(0,0,0,0)" : plan.background,
            signal: options.signal,
            priority: here ? "screen" : "thumbnail",
            ...(options.use === "print" && { use: options.use }),
          });
          return { bitmap, width: plan.width, height: plan.height, page, space: "page", region: plan.region };
        } catch (error) {
          // Replaced or closed meanwhile, or a page the engine cannot draw.
          if (doc === current.doc && !options.signal?.aborted) console.warn("pdf: could not draw a picture of a page", error);
          throw error;
        }
      },
    });
    // Where the engine can search.
    const find: Find | undefined = current.doc.findOnPage
      ? createFind(
          {
            order: () => searchOrder(reader.pages.get()?.current, current.doc.numPages),
            findOnPage: (page, query, signal) => current.doc.findOnPage!(page, query, signal),
            mark: (matches, at) => reader.mark(matches, at),
            reveal: (page, area) => reader.reveal(page, area, true),
          },
          o.maxFindHits ?? DEFAULT_MAX_FIND_HITS,
        )
      : undefined;
    if (withComments) {
      comments = createComments(
        {
          pages: () => current.doc.numPages,
          inParts: () => current.doc.inParts?.get() ?? false,
          comments: (page, signal) => current.doc.comments?.(page, signal) ?? Promise.resolve([]),
          cut: () => current.doc.commentsKnown === "cut",
          show: (comment) => reader.showComment(comment),
          followed: (on) => reader.revealComments(on),
        },
        o.maxComments ?? DEFAULT_MAX_COMMENTS,
        (t, locale) => reader.localize(t, locale),
      );
    }
    layersChanged = () => {
      reader.redraw();
      highlights.relocate();
      find?.restart(true);
      comments?.restart(true);
    };
    loadLayers();
    let unfollowMore = () => {};
    /** Takes the whole document when it comes. */
    const followMore = () => {
      unfollowMore();
      const more = current.doc.more;
      if (!more) return;
      const of = current;
      const take = async () => {
        const next = more.get();
        if (next === null || of !== current) return;
        unfollowMore();
        if (next === "failed") {
          warnings?.set([...(of.doc.warnings?.get() ?? []), { key: "office_more_failed", count: 1 }]);
          ctx.status({ phase: "ready", partial: true });
          return;
        }
        try {
          const sizes = await Promise.all(Array.from({ length: next.numPages }, (_, i) => next.pageSize(i + 1)));
          if (of !== current) return next.destroy();
          current = { doc: next, sizes, shown: { ...next, outline: () => next.outline(limits) } };
          follow();
          // The box is of a comment of the first pages' own list.
          reader.showComment(null);
          reader.grow(current.shown, sizes);
          const papers = paper();
          count.set({ count: next.numPages, space: "page", ...(papers && { paper: papers }) });
          of.doc.destroy();
          highlights.relocate();
          find?.restart(true);
          if (withComments) publishComments();
          comments?.restart(true);
        } catch (error) {
          next.destroy();
          console.warn("pdf: the whole document could not be shown", error);
        }
      };
      unfollowMore = more.subscribe(() => void take());
      void take();
    };
    const highlights = createHighlights(
      {
        pageCount: () => current.doc.numPages,
        async locate(h, signal) {
          const { doc } = current;
          for (const page of searchOrder(h.page, doc.numPages)) {
            if (signal.aborted) return null;
            try {
              const rects = await doc.findText(page, h.text);
              if (rects) return { page, rects };
            } catch (error) {
              if (doc !== current.doc) return null;
              console.warn("pdf: the text of a page could not be read", error);
            }
          }
          return null;
        },
        draw: (items, at) => reader.highlight(items, at),
        reveal: (item, smooth) => item.page !== null && reader.reveal(item.page, union(item.rects), smooth),
      },
      ctx.file.highlights,
      ctx.file.focusHighlight,
    );
    /** The controller of the current document's comments, if it has any to show. */
    const commentsOf = (): Pick<Controllers, "comments"> =>
      comments && current.doc.comments ? { comments: current.doc.commentsKnown ? { ...comments.controller, known: true } : comments.controller } : {};
    /** After another document came: its comments may be there where the last one's were not. */
    const publishComments = () => {
      if (!!current.doc.comments === !!controllers.comments) return;
      delete controllers.comments;
      Object.assign(controllers, commentsOf());
      ctx.controllers({ ...controllers });
    };
    // `page`: the language of the links' labels, where comments are not there to bring it.
    const controllers: Controllers = { page: { localize: (t, locale) => reader.localize(t, locale) }, pages: reader.pages, zoom: reader.zoom, drag: reader.drag, outline: reader.outline, pictures, viewport: reader.viewport, highlights: highlights.controller, ...(find && { find: find.controller }), ...commentsOf(), ...(layers && { layers: layers.controller }), ...(warnings && { warnings }) };
    if (o.attachments !== false && current.doc.files) {
      attachments = createAttachments({
        host,
        ctx,
        maxBytes: o.maxAttachmentBytes ?? DEFAULT_MAX_ATTACHMENT_BYTES,
        // An opened file is an archive's member to the UI, while it is open.
        opened: (archive) => ctx.controllers(archive ? { ...controllers, archive } : controllers),
      });
      attachments.follow(firstFiles);
      controllers.attachments = attachments.controller;
    }
    ctx.status({ phase: "ready" });
    followMore();
    return {
      controllers,
      resize() {
        reader.resize();
        attachments?.resize();
      },
      // The same document with other bytes (a report's preview after an
      // option changed): the zoom and scroll position stay.
      async replace(next) {
        const incoming = await read(next.file.source, next.source, next.signal);
        const old = current;
        current = incoming;
        follow();
        attachments?.follow(filesOf());
        reader.replace(incoming.shown, incoming.sizes, next.file.name);
        const sizes = paper();
        count.set({ count: incoming.doc.numPages, space: "page", ...(sizes && { paper: sizes }) });
        old.doc.destroy();
        loadLayers();
        followMore();
        // Looked for again in the new text; the view stays where it is.
        if (next.file.highlights) highlights.controller.set(next.file.highlights);
        else highlights.relocate();
        find?.restart(true);
        if (errorCode === "office" && withComments) publishComments();
        comments?.restart();
      },
      destroy() {
        unfollowMore();
        for (const stop of unfollow.splice(0)) stop();
        comments?.destroy();
        attachments?.destroy();
        find?.destroy();
        highlights.destroy();
        reader.destroy();
        current.doc.destroy();
      },
    };
  };
  return { mount };
}

export const renderer: Renderer<PdfOptions> = pagesRenderer(
  async (ctx) => (await loadEngine()).createPdfEngine({ assetBase: ctx.assetBase, fonts: ctx.options.fonts, comments: ctx.options.comments, maxKeptPictureBytes: ctx.options.maxKeptPictureBytes }),
  "pdf",
);
