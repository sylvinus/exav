import { languageDirection } from "../core/languages.js";
import { fetchNeeds } from "../core/prefetch.js";
import type { Controllers, RenderContext, Renderer, RendererHandle, Session, ViewerFile } from "../core/types.js";
import { createSurface, SURFACE_DEFAULTS, type Surface } from "../image/surface.js";
import { dicomWorker, openDicom, type DicomEngine } from "./engine.js";
import type { DicomOptions } from "./index.js";
import type { DicomFrame, DicomInfo } from "./types.js";
import { words, type Key, type Say } from "./words.js";

const MAX_BYTES = 512 * 1024 * 1024;
const MAX_INFLATED_BYTES = 512 * 1024 * 1024;
const MAX_FRAME_BYTES = 512 * 1024 * 1024;
const MAX_ELEMENTS = 2_000_000;
const MAX_TAGS = 5000;
const TIMEOUT_MS = 30_000;

/** The reader's codes of why something is not shown (`Why::code`). */
const REASONS = ["compression", "layout", "damaged", "too_large", "no_picture"] as const;

/** An error of the reader, `code:detail`, as a message key and what it is about. */
export function reason(error: unknown): { key: Key; detail: string } {
  const text = error instanceof Error ? error.message : String(error);
  const at = text.indexOf(":");
  const code = text.slice(0, at);
  const key = (REASONS as readonly string[]).includes(code) ? (code as Key) : "unreadable";
  return { key, detail: text.slice(at + 1) };
}

/** The window after a drag of `dx`, `dy` pixels: the width follows x, the level y. */
export function dragged(from: { center: number; window: number }, dx: number, dy: number) {
  // A window of fractions (floating point pixels) is moved by fractions of itself.
  if (!(Number.isInteger(from.window) && Number.isInteger(from.center)) && from.window < 256) {
    const fine = from.window / 512;
    return { center: from.center + dy * fine, window: Math.max(fine, from.window + dx * fine) };
  }
  const step = Math.max(from.window, 256) / 512;
  return {
    center: Math.round(from.center + dy * step),
    window: Math.max(1, Math.round(from.window + dx * step)),
  };
}

function element<K extends keyof HTMLElementTagNameMap>(tag: K, className = "", text = ""): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (className) e.className = `exav-viewer-dicom-${className}`;
  if (text) e.textContent = text;
  return e;
}

/** Not what an encapsulated document is shown with: its format is not known yet. */
export const prefetch = () => fetchNeeds({ workers: [dicomWorker] });

export const renderer: Renderer<DicomOptions> = {
  async mount(host, ctx) {
    ctx.status({ phase: "loading" });
    const o = ctx.options;
    const maxBytes = o.maxBytes ?? MAX_BYTES;
    const blob = await ctx.source.blob();
    let engine: DicomEngine | null = null;
    let failed: { key: Key; detail: string } | null = null;
    if (maxBytes && blob.size > maxBytes) failed = { key: "too_large", detail: "" };
    else {
      const limits = {
        maxInflatedBytes: o.maxInflatedBytes ?? MAX_INFLATED_BYTES,
        maxFrameBytes: o.maxFrameBytes ?? MAX_FRAME_BYTES,
        maxElements: o.maxElements ?? MAX_ELEMENTS,
        maxTags: o.maxTags ?? MAX_TAGS,
      };
      try {
        engine = await openDicom(blob, limits, o.timeoutMs ?? TIMEOUT_MS, ctx.signal);
      } catch (error) {
        if (ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
        console.warn("dicom: not read", error);
        failed = reason(error);
      }
    }
    if (ctx.signal.aborted) {
      engine?.destroy();
      throw new DOMException("aborted", "AbortError");
    }
    return show(host, ctx, engine, failed);
  },
};

async function show(
  host: HTMLElement,
  ctx: RenderContext<DicomOptions>,
  engine: DicomEngine | null,
  failed: { key: Key; detail: string } | null,
): Promise<RendererHandle> {
  let say: Say = words();
  /** Texts set again when the language changes. */
  const labels: (() => void)[] = [];
  const label = (set: () => void) => {
    labels.push(set);
    set();
  };
  const info: DicomInfo | null = engine?.info ?? null;
  const image = info?.image ?? null;

  const root = element("div", "root");
  const notice = element("p", "notice");
  notice.setAttribute("role", "note");
  label(() => (notice.textContent = say("notice")));
  const bar = element("div", "bar");
  const main = element("div", "main");
  const stage = element("div", "stage");
  stage.dir = "ltr";
  const panel = element("div", "panel");
  panel.tabIndex = 0;
  const messages = element("div", "messages");
  messages.setAttribute("role", "status");
  main.append(stage, panel);
  root.append(notice, bar, messages, main);
  host.append(root);

  const message = (key: Key, vars: () => Record<string, string | number> = () => ({}), where = messages) => {
    const p = element("p", "message");
    label(() => (p.textContent = say(key, vars())));
    where.append(p);
    return p;
  };

  const button = (className: string, text: () => string, run: () => void) => {
    const b = element("button", className);
    b.type = "button";
    label(() => (b.textContent = text()));
    b.addEventListener("click", run);
    bar.append(b);
    return b;
  };

  let destroyed = false;
  let surface: Surface | null = null;
  let nested: { session: Session; surface: HTMLElement } | null = null;
  let unfollow: (() => void) | null = null;

  const controllers: Controllers = {
    page: {
      localize(t, locale) {
        say = words(t);
        root.dir = languageDirection(locale);
        for (const set of labels) set();
      },
    },
  };

  // ── the elements ──
  if (info) {
    const table = (rows: DicomInfo["tags"]) => {
      const t = element("table", "table");
      const head = t.createTHead().insertRow();
      for (const key of ["col_tag", "col_name", "col_value"] as const) {
        const th = element("th");
        label(() => (th.textContent = say(key)));
        head.append(th);
      }
      const body = t.createTBody();
      for (const [depth, tag, name, value] of rows) {
        const row = body.insertRow();
        const cell = row.insertCell();
        cell.textContent = tag;
        cell.style.paddingInlineStart = `${0.25 + Math.min(depth, 8) * 0.75}rem`;
        row.insertCell().textContent = name;
        row.insertCell().textContent = value;
      }
      return t;
    };
    const technical = info.tags.filter((t) => t[4] === 1);
    const other = info.tags.filter((t) => t[4] !== 1);
    const heading = element("h3");
    label(() => (heading.textContent = say("technical")));
    panel.append(heading, table(technical));
    if (other.length) {
      const fold = element("details", "fold");
      const summary = element("summary");
      label(() => (summary.textContent = say("other", { count: other.length })));
      fold.append(summary);
      // Built when first unfolded: until then no name is in the page.
      fold.addEventListener("toggle", () => {
        if (fold.open && fold.childElementCount === 1) fold.append(table(other));
      });
      panel.append(fold);
    }
    if (info.unlisted) message("unlisted", () => ({ count: info.unlisted }), panel);
    for (const note of info.notes) message(`note_${note}` as Key);
  }

  const notShown = (why: { key: Key; detail: string }) => message(why.key, () => ({ detail: why.detail }));

  // ── the picture ──
  /** Whether frames are on screen, with their controls. */
  let pictured = !!(engine && image);
  if (engine && image) {
    const canvas = document.createElement("canvas");
    canvas.width = image.cols;
    canvas.height = image.rows;
    const paint = canvas.getContext("2d");
    surface = createSurface(stage, canvas, { width: image.cols, height: image.rows * image.aspect }, { ...SURFACE_DEFAULTS, maxScale: 32 });
    controllers.zoom = surface.zoom;
    controllers.image = surface;

    let index = 0;
    /** The window asked for; undefined: the file's. */
    let asked: { center: number; window: number } | undefined;
    let applied: { center: number; window: number } | undefined;
    let drawing = false;
    let again = false;
    /** What is said of the frame: not shown, or cut. */
    let failure: HTMLElement | null = null;
    let said = "";
    let shown = false;
    const inputs: { level?: HTMLInputElement; window?: HTMLInputElement } = {};

    const draw = async () => {
      if (drawing) {
        again = true;
        return;
      }
      drawing = true;
      do {
        again = false;
        let frame: DicomFrame | null = null;
        let why: { key: Key; detail: string } | null = null;
        try {
          frame = await engine.render(index, asked);
        } catch (error) {
          why = reason(error);
          if (!destroyed) console.warn("dicom: frame not shown", error);
        }
        if (destroyed) return;
        why ??= frame?.cut ? { key: "frame_cut", detail: "" } : null;
        // The same words are left alone: a drag of the window draws many times.
        const next = why ? `${why.key}:${why.detail}` : "";
        if (next !== said) {
          said = next;
          failure?.remove();
          failure = why ? notShown(why) : null;
        }
        // Nothing of another frame stays under the message.
        shown = !!frame;
        canvas.style.visibility = shown ? "" : "hidden";
        if (!frame || !paint) continue;
        paint.putImageData(new ImageData(new Uint8ClampedArray(frame.rgba), frame.width, frame.height), 0, 0);
        applied = frame.center === undefined || frame.window === undefined ? undefined : { center: frame.center, window: frame.window };
        if (inputs.level && applied) inputs.level.value = String(applied.center);
        if (inputs.window && applied) inputs.window.value = String(applied.window);
        canvas.dataset.frame = String(index);
      } while (again);
      drawing = false;
    };

    let windowing = false;
    if (!image.color) {
      for (const key of ["level", "window"] as const) {
        const wrap = element("label", "field");
        const name = element("span");
        label(() => (name.textContent = say(key)));
        const input = element("input", "number");
        input.type = "number";
        input.step = "any";
        inputs[key] = input;
        input.addEventListener("change", () => {
          const center = Number(inputs.level!.value);
          const width = Number(inputs.window!.value);
          if (!Number.isFinite(center) || !(width > 0)) return;
          asked = { center, window: width };
          void draw();
        });
        wrap.append(name, input);
        bar.append(wrap);
      }
      button("button", () => say("reset"), () => {
        asked = undefined;
        void draw();
      });
      // A mouse drags the window; a finger moves the picture until asked.
      windowing = window.matchMedia?.("(pointer: fine)").matches ?? true;
      const toggle = button("mode", () => say(windowing ? "drag_window" : "drag_move"), () => {
        windowing = !windowing;
        toggle.textContent = say(windowing ? "drag_window" : "drag_move");
        stage.classList.toggle("exav-viewer-dicom-windowing", windowing);
      });
      stage.classList.toggle("exav-viewer-dicom-windowing", windowing);

      let from: { x: number; y: number; center: number; window: number; pointer: number } | null = null;
      stage.addEventListener(
        "pointerdown",
        (e) => {
          if (!windowing || !applied || e.button !== 0 || !e.isPrimary) return;
          // Before the surface, which would pan.
          e.stopPropagation();
          e.preventDefault();
          from = { x: e.clientX, y: e.clientY, ...applied, pointer: e.pointerId };
          stage.setPointerCapture(e.pointerId);
        },
        true,
      );
      stage.addEventListener("pointermove", (e) => {
        if (!from || e.pointerId !== from.pointer) return;
        asked = dragged(from, e.clientX - from.x, e.clientY - from.y);
        void draw();
      });
      for (const type of ["pointerup", "pointercancel"] as const) {
        stage.addEventListener(type, () => (from = null));
      }
    }

    if (image.frames > 1) {
      const wrap = element("label", "frames");
      const name = element("span");
      const slider = element("input", "slider");
      slider.type = "range";
      slider.min = "1";
      slider.max = String(image.frames);
      slider.value = "1";
      label(() => {
        name.textContent = say("frame", { current: index + 1, total: image.frames });
        slider.setAttribute("aria-label", name.textContent);
      });
      slider.addEventListener("input", () => {
        index = Number(slider.value) - 1;
        name.textContent = say("frame", { current: index + 1, total: image.frames });
        slider.setAttribute("aria-label", name.textContent);
        void draw();
      });
      wrap.append(name, slider);
      bar.append(wrap);
    }
    if (image.declared > image.frames) message("missing_frames", () => ({ count: image.declared - image.frames }));
    await draw();
    // The one frame there is was not shown: nothing to control, and the elements take the room.
    if (!shown && image.frames === 1) {
      surface.destroy();
      surface = null;
      delete controllers.zoom;
      delete controllers.image;
      bar.replaceChildren();
      pictured = false;
    }
  }
  if (!pictured) {
    stage.hidden = true;
    root.classList.add("exav-viewer-dicom-no-picture");
    if (failed) notShown(failed);
    else if (info?.reason && !(info.document && info.reason.code === "no_picture")) {
      notShown(reason(new Error(`${info.reason.code}:${info.reason.detail}`)));
    }
  }

  // ── the elements' button ──
  if (info && pictured) {
    panel.hidden = true;
    const tags = button("button", () => say("tags"), () => {
      panel.hidden = !panel.hidden;
      tags.setAttribute("aria-pressed", String(!panel.hidden));
    });
    tags.setAttribute("aria-pressed", "false");
  }
  panel.hidden ||= !info;

  // ── the encapsulated document ──
  if (engine && info?.document && !image) {
    const { mime } = info.document;
    const extension = mime.toLowerCase() === "application/pdf" ? "pdf" : mime.toLowerCase().endsWith("/xml") ? "xml" : "bin";
    try {
      const bytes = await engine.document();
      const name = `${ctx.file.name}.${extension}`;
      const format = bytes && (await ctx.detector.detectBytes(name, bytes, bytes.length, ctx.signal));
      if (bytes && format && format !== "dicom" && !destroyed) {
        const file: ViewerFile = { id: `${ctx.file.id}:document`, name, path: name, format, source: { bytes } };
        const inner = element("div", "document");
        inner.dir = "ltr";
        main.prepend(inner);
        panel.hidden = true;
        const tags = button("button", () => say("tags"), () => {
          panel.hidden = !panel.hidden;
          inner.hidden = !panel.hidden;
          tags.setAttribute("aria-pressed", String(!panel.hidden));
        });
        tags.setAttribute("aria-pressed", "false");
        const session = ctx.mountNested(inner, file);
        nested = { session, surface: inner };
        // The document's controllers, with the page's own words kept.
        unfollow = session.controllers.subscribe(() => ctx.controllers({ ...session.controllers.get(), ...controllers }));
        ctx.controllers({ ...session.controllers.get(), ...controllers });
      } else if (!destroyed) message("document_unread", () => ({ detail: mime }));
    } catch (error) {
      console.warn("dicom: document not opened", error);
      if (!destroyed) message("document_unread", () => ({ detail: mime }));
    }
  }

  ctx.status({ phase: "ready" });
  return {
    // Those of a document were published above, and follow it.
    controllers: nested ? {} : controllers,
    resize() {
      surface?.resize();
      nested?.session.resize();
    },
    destroy() {
      destroyed = true;
      unfollow?.();
      surface?.destroy();
      nested?.session.destroy();
      engine?.destroy();
      root.remove();
    },
  };
}
