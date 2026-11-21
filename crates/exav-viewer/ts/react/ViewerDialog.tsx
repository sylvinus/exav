import { useCallback, useEffect, useState, type ReactNode, type Ref } from "react";

import { canOpenInTab } from "../core/source.js";
import type { ViewerFile } from "../core/types.js";
import { useViewerContext } from "./context.js";
import { ChevronLeft, ChevronRight, Close, Download, External, Spinner } from "./icons.js";
import { Piece } from "./parts.js";
import { ViewerBody, type ViewerBodyHandle } from "./ViewerBody.js";

export interface ViewerDialogItem<Meta = unknown> extends ViewerFile<Meta> {
  /** The heading. */
  title: string;
  /** After the title, quieter: "Page 3". */
  hint?: string;
  /**
   * Download. `resolveUrl` for a URL signed on demand (the server names the
   * file: `download=` is ignored cross-origin). Without it, an anchor with
   * `download` on the source URL. Neither and no URL: no button.
   */
  download?: { resolveUrl?: () => Promise<string>; fileName?: string };
}

export interface ViewerDialogProps<Meta = unknown> {
  items: readonly ViewerDialogItem<Meta>[];
  /** `null` is closed. */
  index: number | null;
  onIndexChange: (index: number | null) => void;
  /** "full": the window less 2rem all round. "page": the same height, at most 72rem wide. */
  width?: "full" | "page";
  /** A line between the header and the body. */
  notice?: ReactNode;
  onDownloadError?: (error: unknown, item: ViewerDialogItem<Meta>) => void;
  /** Extra footer actions, before "open in a new tab" and "download". */
  actions?: (item: ViewerDialogItem<Meta>) => ReactNode;
  /** The body's handle (`ViewerBodyHandle`): to a page or a highlight of the file shown. */
  ref?: Ref<ViewerBodyHandle>;
  /**
   * Who takes Left and Right (previous and next) when a model or drawing has
   * the focus. "canvas" (default): the canvas, which moves its view with them;
   * the dialog takes the keys the canvas leaves. "dialog": the dialog always
   * takes them, and the canvas keeps Up, Down, Shift and an arrow, `+`, `-`
   * and `0`. A frame's canvas does not see this prop: set `arrowKeys:
   * "vertical"` in `sandbox.options` (`cad`, `ifc`, `model`) there. The
   * canvases' own `arrowKeys` option has the same effect in the page.
   */
  arrows?: "canvas" | "dialog";
}

/** The URL a source has, when it is a plain one. */
function urlOf(item: ViewerFile): string | null {
  return item.source && "url" in item.source ? item.source.url : null;
}

/** Clicks a temporary anchor: added to the document first, for Firefox. */
async function download(resolve: () => Promise<string>, fileName?: string) {
  const url = await resolve();
  const a = document.createElement("a");
  a.href = url;
  a.rel = "noopener";
  if (fileName) a.download = fileName;
  document.body.append(a);
  a.click();
  a.remove();
}

/**
 * A stack of files in a dialog: prev and next (buttons, and ArrowLeft and
 * ArrowRight on the window, since a canvas takes focus when touched; see
 * `arrows` for who wins when the canvas has it), the
 * "2 / 11" counter, "Page 4 / 9" beside it when the body reports pages,
 * "open in a new tab" for a URL that outlives the page, download, Escape to
 * close. Every control is at least 44px.
 */
export function ViewerDialog<Meta = unknown>({ items, index, onIndexChange, width = "full", notice, onDownloadError, actions, ref, arrows = "canvas" }: ViewerDialogProps<Meta>) {
  const { t } = useViewerContext();
  const open = index !== null;
  const item = index === null ? null : (items[index] ?? null);
  const [saving, setSaving] = useState(false);
  const [pages, setPages] = useState<{ current: number; total: number } | null>(null);
  useEffect(() => setPages(null), [item?.id]);
  const onPages = useCallback((p: { unit: "page" | "slide"; current: number; total: number } | null) => setPages(p && p.unit === "page" ? p : null), []);

  const n = items.length;
  const go = useCallback(
    (delta: number) => {
      if (index === null || n < 2) return;
      onIndexChange((index + delta + n) % n);
    },
    [index, n, onIndexChange],
  );
  useEffect(() => {
    if (!open) return;
    // A text box (the drawing's find) takes the arrows to move its caret.
    const typing = (e: KeyboardEvent) => e.target instanceof Element && e.target.closest("input:not([type=checkbox]):not([type=radio]), textarea, select, [contenteditable]");
    // Left and Right taken before the canvas sees them (`arrows: "dialog"`); the event goes no further, the listener below included.
    const early = (e: KeyboardEvent) => {
      if (arrows !== "dialog" || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey || typing(e)) return;
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      e.stopPropagation();
      go(e.key === "ArrowLeft" ? -1 : 1);
    };
    const onKey = (e: KeyboardEvent) => {
      // A canvas that took the arrow to move its view (a 3D model, a drawing).
      if (e.defaultPrevented) return;
      if (typing(e)) return;
      if (e.key === "ArrowLeft") go(-1);
      else if (e.key === "ArrowRight") go(1);
      // Escape handed back by a sandboxed frame: the dialog closes only on one the browser saw.
      else if (e.key === "Escape" && !e.isTrusted && e.target instanceof HTMLIFrameElement) onIndexChange(null);
    };
    window.addEventListener("keydown", early, true);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", early, true);
      window.removeEventListener("keydown", onKey);
    };
  }, [open, go, onIndexChange, arrows]);

  const url = item ? urlOf(item) : null;
  const save = () => {
    const resolve = item?.download?.resolveUrl;
    if (!item || !resolve) return;
    setSaving(true);
    download(resolve, item.download?.fileName)
      .catch((error) => onDownloadError?.(error, item))
      .finally(() => setSaving(false));
  };

  const title = item ? (
    <>
      {item.title}
      {item.hint && <span className="exav-viewer-hint">{item.hint}</span>}
    </>
  ) : null;

  return (
    <Piece
      name="Shell"
      props={{
        open,
        onClose: () => onIndexChange(null),
        title: item?.title ?? "",
        width,
        children: item && (
          <div className="exav-viewer-dialog-inner">
            <header className="exav-viewer-dialog-head">
              <h2 className="exav-viewer-dialog-title">{title}</h2>
              <button type="button" className="exav-viewer-icon-button" onClick={() => onIndexChange(null)} aria-label={t("close")}>
                <Close />
              </button>
            </header>
            {notice}
            <div className="exav-viewer-frame">
              <ViewerBody key={item.id} file={item} onPages={onPages} ref={ref} />
            </div>
            <footer className="exav-viewer-dialog-foot">
              <div className="exav-viewer-foot-left">
                {n > 1 && (
                  <>
                    <button type="button" className="exav-viewer-icon-button" onClick={() => go(-1)} aria-label={t("prev")}>
                      <ChevronLeft />
                    </button>
                    <button type="button" className="exav-viewer-icon-button" onClick={() => go(1)} aria-label={t("next")}>
                      <ChevronRight />
                    </button>
                    <span className="exav-viewer-counter" aria-live="polite">
                      {t("counter", { current: (index ?? 0) + 1, total: n })}
                    </span>
                  </>
                )}
                {pages && pages.total > 1 && (
                  <span className={`exav-viewer-counter exav-viewer-muted${n > 1 ? " exav-viewer-separated" : ""}`} aria-live="polite">
                    {t("page_of", pages)}
                  </span>
                )}
              </div>
              <div className="exav-viewer-foot-right">
                {actions?.(item)}
                {canOpenInTab(url) && (
                  <a className="exav-viewer-button exav-viewer-button-outline" href={url ?? ""} target="_blank" rel="noreferrer">
                    <External />
                    {t("open_in_tab")}
                  </a>
                )}
                {item.download?.resolveUrl ? (
                  <button type="button" className="exav-viewer-button" disabled={saving} onClick={save}>
                    {saving ? <Spinner /> : <Download />}
                    {t("download")}
                  </button>
                ) : url ? (
                  <a className="exav-viewer-button" href={url} download={item.download?.fileName ?? true}>
                    <Download />
                    {t("download")}
                  </a>
                ) : null}
              </div>
            </footer>
          </div>
        ),
      }}
    />
  );
}
