/**
 * A presentation shown full screen, on black, nothing around the slide. The
 * slides are drawn by `pictures` on a canvas of this page: the sandboxed
 * frame takes no key and no click meanwhile, and a slide's links are not
 * followed.
 */
import { useEffect, useRef, useState } from "react";
import { createPortal, flushSync } from "react-dom";

import { MAX_PICTURE_EDGE } from "../core/pictures.js";
import type { PagesController, PicturesController } from "../core/types.js";
import { useViewerContext } from "./context.js";
import { useStore } from "./hooks.js";
import { Present } from "./icons.js";

export interface PresentToggleProps {
  pages: PagesController;
  pictures: PicturesController;
}

/** A finger that moves this far sideways turns the slide, in CSS pixels. */
const SWIPE = 40;
/** The pointer is hidden when still this long. */
const STILL_MS = 2000;

/** What a key does: slides forward, or the first or last one. */
const KEYS: Record<string, number | "first" | "last"> = {
  ArrowRight: 1,
  ArrowDown: 1,
  PageDown: 1,
  Enter: 1,
  " ": 1,
  n: 1,
  ArrowLeft: -1,
  ArrowUp: -1,
  PageUp: -1,
  Backspace: -1,
  p: -1,
  Home: "first",
  End: "last",
};

const fullscreenIn = (el: Node) => (el.getRootNode() as Document | ShadowRoot).fullscreenElement;

export function PresentToggle({ pages, pictures }: PresentToggleProps) {
  const { t } = useViewerContext();
  const s = useStore(pages);
  const button = useRef<HTMLButtonElement>(null);
  const screen = useRef<HTMLDivElement>(null);
  /** The slide it starts at; null: not presenting. */
  const [from, setFrom] = useState<number | null>(null);
  if (s?.unit !== "slide" || !s.total || typeof document === "undefined" || !document.fullscreenEnabled) return null;
  const start = () => {
    flushSync(() => setFrom(s.current));
    // A refusal (a host page in a frame without `allow="fullscreen"`) leaves the view as it was.
    screen.current?.requestFullscreen().then(
      () => screen.current?.focus(),
      () => setFrom(null),
    );
  };
  const end = (page: number) => {
    setFrom(null);
    pages.goTo?.(page);
    button.current?.focus();
  };
  const body = button.current?.closest(".exav-viewer-body");
  return (
    <>
      <button ref={button} type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" onClick={start} aria-label={t("present")} title={t("present")}>
        <Present />
      </button>
      {from !== null && body && createPortal(<Screen at={screen} from={from} total={s.total} pictures={pictures} onEnd={end} />, body)}
    </>
  );
}

function Screen({ at, from, total, pictures, onEnd }: { at: React.RefObject<HTMLDivElement | null>; from: number; total: number; pictures: PicturesController; onEnd(page: number): void }) {
  const { t } = useViewerContext();
  const canvas = useRef<HTMLCanvasElement>(null);
  const [page, setPage] = useState(from);
  const [size, setSize] = useState<{ width: number; height: number } | null>(null);
  const latest = useRef({ page, onEnd });
  latest.current = { page, onEnd };

  useEffect(() => {
    const el = at.current!;
    const go = (to: number | "first" | "last") => setPage((p) => Math.max(1, Math.min(total, to === "first" ? 1 : to === "last" ? total : p + to)));
    let shown = false;
    const onChange = () => {
      const on = fullscreenIn(el) === el;
      if (shown && !on) latest.current.onEnd(latest.current.page);
      shown = on;
    };
    // Native: a dialog around the viewer turns files on the same keys, and hears them before React does.
    const onKey = (e: KeyboardEvent) => {
      e.stopPropagation();
      const to = e.ctrlKey || e.metaKey || e.altKey ? undefined : KEYS[e.key];
      if (to === undefined) return;
      e.preventDefault();
      go(to);
    };
    let down: number | null = null;
    const onDown = (e: PointerEvent) => {
      down = e.isPrimary && e.button === 0 ? e.clientX : null;
    };
    const onUp = (e: PointerEvent) => {
      if (down === null || !e.isPrimary) return;
      const moved = e.clientX - down;
      down = null;
      go(e.pointerType !== "mouse" && moved > SWIPE ? -1 : 1);
    };
    let still = 0;
    const onMove = () => {
      el.style.cursor = "";
      clearTimeout(still);
      still = window.setTimeout(() => (el.style.cursor = "none"), STILL_MS);
    };
    onMove();
    const measure = () => {
      const dpr = window.devicePixelRatio || 1;
      setSize({ width: Math.round(el.clientWidth * dpr), height: Math.round(el.clientHeight * dpr) });
    };
    const observer = typeof ResizeObserver === "function" ? new ResizeObserver(measure) : null;
    observer?.observe(el);
    document.addEventListener("fullscreenchange", onChange);
    el.addEventListener("keydown", onKey);
    el.addEventListener("pointerdown", onDown);
    el.addEventListener("pointerup", onUp);
    el.addEventListener("pointermove", onMove);
    return () => {
      clearTimeout(still);
      observer?.disconnect();
      document.removeEventListener("fullscreenchange", onChange);
      el.removeEventListener("keydown", onKey);
      el.removeEventListener("pointerdown", onDown);
      el.removeEventListener("pointerup", onUp);
      el.removeEventListener("pointermove", onMove);
      if (fullscreenIn(el) === el) void document.exitFullscreen().catch(() => {});
    };
  }, [at, total]);

  /** The slides drawn or being drawn at this size: the one shown and those beside it. */
  const drawn = useRef(new Map<number, { picture: Promise<ImageBitmap>; abort: AbortController }>());
  const drop = (keep: (page: number) => boolean) => {
    for (const [n, { picture, abort }] of drawn.current) {
      if (keep(n)) continue;
      drawn.current.delete(n);
      abort.abort();
      picture.then((b) => b.close(), () => {});
    }
  };
  useEffect(() => () => drop(() => false), [size, pictures]);
  useEffect(() => {
    if (!size?.width || !size.height) return undefined;
    let over = false;
    const ask = (n: number) => {
      const had = drawn.current.get(n);
      if (had) return had.picture;
      const [w, h] = pictures.get().paper?.[n - 1] ?? [size.width, size.height];
      const scale = Math.min(size.width / w, size.height / h, MAX_PICTURE_EDGE / Math.max(w, h));
      const abort = new AbortController();
      const picture = pictures.raster(n, { width: Math.max(1, Math.round(w * scale)), height: Math.max(1, Math.round(h * scale)), signal: abort.signal }).then((r) => r.bitmap);
      picture.catch(() => {});
      drawn.current.set(n, { picture, abort });
      return picture;
    };
    drop((n) => Math.abs(n - page) <= 1);
    ask(page).then(
      (bitmap) => {
        const c = canvas.current;
        if (over || !c) return;
        c.width = bitmap.width;
        c.height = bitmap.height;
        c.getContext("2d")?.drawImage(bitmap, 0, 0);
        if (page < total) void ask(page + 1);
      },
      (error: unknown) => {
        if (over) return;
        console.warn("viewer: a slide could not be drawn", error);
        // Not the slide before under this one's number.
        if (canvas.current) canvas.current.width = 0;
      },
    );
    return () => {
      over = true;
    };
  }, [page, size, pictures, total]);

  return (
    <div ref={at} className="exav-viewer-present" tabIndex={-1} role="group" aria-label={t("present")}>
      <canvas ref={canvas} aria-hidden="true" />
      <span className="exav-viewer-present-said" aria-live="polite">
        {t("slide_of", { current: page, total })}
      </span>
    </div>
  );
}
