import { useCallback, useContext, useEffect, useImperativeHandle, useMemo, useRef, useState, type ReactNode, type Ref } from "react";
import { createPortal, flushSync } from "react-dom";

import { isFindKey } from "../core/keys.js";
import type { Controllers, Session, Status, ViewerFile } from "../core/types.js";
import { useViewerContext } from "./context.js";
import { languageDirection } from "./messages.js";
import { PanelChoiceContext, PanelContext, RAIL_FITS, shownSession, useSession, useStore, whenControllers, type PanelChoice, type PanelInfo } from "./hooks.js";
import { Piece } from "./parts.js";

export interface ViewerBodyProps {
  file: ViewerFile;
  /** "default": the rails, pager and overlays. "none": the surface alone. */
  chrome?: "default" | "none";
  onStatus?: (status: Status) => void;
  /** Pages of a PDF or a Word document, slides of a presentation. */
  onPages?: (pages: { unit: "page" | "slide"; current: number; total: number } | null) => void;
  /**
   * Ctrl+F (Cmd+F on a Mac) with the focus in the viewer opens the find of
   * what is shown, where it has one, in place of the browser's; with the box
   * focused it goes to the browser. Default true. In a `ViewerDialog`, the
   * focus anywhere in the dialog counts.
   */
  findKey?: boolean;
  className?: string;
  /**
   * Drawn in the stage, over the surface, after the default overlays: a
   * node, or a function of the session's state, for a host's own zoom
   * buttons say. With an archive member open, these are the archive's;
   * follow `controllers.archive.opened.session` to reach the member's.
   */
  children?: ReactNode | ((state: { session: Session | null; status: Status; controllers: Controllers }) => ReactNode);
  /** Moves the view from the host: to a page, to one of the file's `highlights`. */
  ref?: Ref<ViewerBodyHandle>;
}

/**
 * What `ref` gives. Each acts on the session on screen (an archive's member
 * when one is open), once its document is shown if it is not yet.
 */
export interface ViewerBodyHandle {
  /** 1-based. */
  goToPage(page: number): void;
  /** By its `id`. */
  goToHighlight(id: string): void;
}

/**
 * The chrome of one session: its overlays where it draws, its rails in
 * `rails`, and the bars that lead back out of an archive in `bars`, above
 * the overlays' reach. An archive with a member open hands all three to the
 * member's own session, one level down, so a PDF inside a zip has its
 * outline.
 */
interface LayerProps {
  session: Session;
  depth: number;
  rails: HTMLElement | null;
  bars: HTMLElement | null;
  /** The viewer's box, or null where the find has no key. */
  findKeyOn: HTMLElement | null;
  /** For the files shown here, one after the other. */
  sidePanel: PanelChoice;
}

function Layer({ session, depth, rails, bars, findKeyOn, sidePanel }: LayerProps) {
  const status = useStore(session.status) ?? { phase: "loading" as const };
  const c = useStore(session.controllers) ?? {};
  const archive = useStore(c.archive);
  const warnings = useStore(c.warnings);
  const info = useStore(c.info);
  const sections = useStore(c.outline)?.length ?? 0;
  const opened = archive?.opened;
  // The rail's fold state is here, as its toggle is among the tools. The width is read once: turning a tablet must not close it.
  const [wide] = useState(() => typeof window === "undefined" || window.innerWidth >= RAIL_FITS);
  /** What the person last did with the panel; null: nothing. It holds for the files that follow. */
  const [choice, choose] = sidePanel;
  /** Opened by the find key: for this file only. */
  const [found, setFound] = useState(false);
  /** The comments of a Word file are listed: for this file only. */
  const [commented, setCommented] = useState(false);
  useEffect(() => {
    setFound(false);
    setCommented(false);
  }, [session]);
  // A drawing's find is the one that comes with layouts; slides and sheets have theirs without an outline.
  const ofDocument = !!c.outline || (!!c.find && !c.layouts);
  // A document's panel is open by itself only for two sections or more.
  const panelOpen = found || commented || (choice ?? (wide && (!ofDocument || sections >= 2)));
  const setPanelOpen = useCallback(
    (open: boolean) => {
      setFound(false);
      setCommented(false);
      choose(open);
    },
    [choose],
  );
  const [panel, setPanel] = useState<PanelInfo | null>(null);
  const panelContext = useMemo(() => ({ open: panelOpen, setOpen: setPanelOpen, register: setPanel }), [panelOpen, setPanelOpen]);
  const find = opened ? undefined : c.find;
  useEffect(() => {
    if (!find || !findKeyOn) return undefined;
    const target = findKeyOn.closest<HTMLElement>("dialog.exav-viewer-dialog") ?? findKeyOn;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || !isFindKey(e)) return;
      // A key the frame handed back arrives on the `<iframe>` wherever the focus is.
      const focused = (target.getRootNode() as Document | ShadowRoot).activeElement;
      if (!focused || !target.contains(focused)) return;
      const box = () => findKeyOn.querySelector<HTMLInputElement>(".exav-viewer-find input");
      if (!box()) flushSync(() => setFound(true));
      const input = box();
      // Pressed again in the box, the key is the browser's.
      if (!input || input === focused) return;
      e.preventDefault();
      input.focus();
      input.select();
    };
    target.addEventListener("keydown", onKey);
    find.takeKey?.(true);
    return () => {
      target.removeEventListener("keydown", onKey);
      find.takeKey?.(false);
    };
  }, [find, findKeyOn]);
  const comments = opened ? undefined : c.comments;
  const { t, locale } = useViewerContext();
  useEffect(() => {
    comments?.localize?.(t, locale);
  }, [comments, t, locale]);
  const page = c.page;
  useEffect(() => {
    page?.localize(t, locale);
  }, [page, t, locale]);
  // A sandboxed frame hears no press outside itself: the host's closes the box.
  useEffect(() => {
    if (!comments || !rails) return undefined;
    const onPress = (e: PointerEvent) => {
      const at = e.composedPath()[0];
      if (at instanceof Element && !at.closest(".exav-viewer-surface, .exav-viewer-comments")) comments.open(null);
    };
    document.addEventListener("pointerdown", onPress, true);
    return () => document.removeEventListener("pointerdown", onPress, true);
  }, [comments, rails]);
  if (opened && c.archive) {
    return (
      <>
        {bars &&
          createPortal(
            // Portals into one element do not keep their order: `order` does.
            <div className="exav-viewer-stack" style={{ order: depth }}>
              <Piece name="ArchiveBack" props={{ archive: c.archive, name: opened.member.name }} />
            </div>,
            bars,
          )}
        <Layer session={opened.session} depth={depth + 1} rails={rails} bars={bars} findKeyOn={findKeyOn} sidePanel={sidePanel} />
      </>
    );
  }
  // A model with nothing in it has no figures to show.
  const drawingFind = ofDocument ? undefined : c.find;
  const drawingLayers = c.outline ? undefined : c.layers;
  const drawing = drawingLayers || c.storeys || c.layouts || c.ground || c.selection || drawingFind || (info?.triangles ?? 0) + (info?.points ?? 0) > 0;
  return (
    <PanelContext.Provider value={panelContext}>
      {c.archive && <Piece name="ArchiveList" props={{ archive: c.archive }} />}
      {c.pages && <Piece name="SlidePager" props={{ pages: c.pages }} />}
      {c.pages && <Piece name="SlideNotes" props={{ pages: c.pages }} />}
      {c.sheets && <Piece name="CellBar" props={{ sheets: c.sheets }} />}
      {c.sheets && <Piece name="SheetTabs" props={{ sheets: c.sheets }} />}
      {warnings && <Piece name="Warnings" props={{ warnings }} />}
      {(c.zoom || c.drag || c.pictures || panel) && (
        <div className="exav-viewer-tools">
          {c.pages && <Piece name="PageBox" props={{ pages: c.pages }} />}
          {c.drag && <Piece name="DragToggle" props={{ drag: c.drag }} />}
          {c.zoom && <Piece name="ZoomControls" props={{ zoom: c.zoom }} />}
          <div className="exav-viewer-tool-group exav-viewer-tool-end" role="group">
            {c.pictures && <Piece name="PrintButton" props={{ pictures: c.pictures, pages: c.pages }} />}
            {c.pages && c.pictures && <Piece name="PresentToggle" props={{ pages: c.pages, pictures: c.pictures }} />}
            <Piece name="FullscreenToggle" props={{}} />
            {panel && c.comments?.known && <Piece name="CommentsToggle" props={{ open: commented, toggle: () => setCommented(!commented) }} />}
            {panel && <Piece name="PanelToggle" props={{ ...panel, open: panelOpen, toggle: () => setPanelOpen(!panelOpen) }} />}
          </div>
        </div>
      )}
      <Piece name="StatusOverlay" props={{ status, format: session.format }} />
      {rails &&
        createPortal(
          <>
            {ofDocument && <Piece name="OutlineRail" props={{ outline: c.outline, find: c.find, comments: c.comments?.known && !commented ? undefined : c.comments, layers: c.layers, attachments: c.attachments }} />}
            {drawing && <Piece name="DrawingRail" props={{ layers: drawingLayers, storeys: c.storeys, layouts: c.layouts, ground: c.ground, selection: c.selection, find: drawingFind, info: c.info, format: session.format }} />}
          </>,
          rails,
        )}
    </PanelContext.Provider>
  );
}

/**
 * Reports the pages of the session on screen: with an archive member open,
 * the member's (a PDF inside a zip has its own page counter), the archive's
 * own otherwise (none).
 */
function PagesOf({ session, onPages }: { session: Session; onPages: NonNullable<ViewerBodyProps["onPages"]> }) {
  const c = useStore(session.controllers) ?? {};
  const opened = useStore(c.archive)?.opened;
  const pages = useStore(c.pages);
  // Block body: a host callback may return a value, which React would take for the cleanup.
  useEffect(() => {
    if (!opened) onPages(pages ?? null);
  }, [opened, pages, onPages]);
  return opened ? <PagesOf session={opened.session} onPages={onPages} /> : null;
}

/**
 * One file, without the dialog. Keyed on `file.id` inside: a new id ends the
 * previous session first, which is what frees its worker, WebGL context and
 * bitmaps.
 */
export function ViewerBody({ file, chrome = "default", findKey = true, onStatus, onPages, className, children, ref: handle }: ViewerBodyProps) {
  const { session, status, controllers, ref } = useSession(file.source ? file : null);
  const [body, setBody] = useState<HTMLDivElement | null>(null);
  const [rails, setRails] = useState<HTMLDivElement | null>(null);
  const [bars, setBars] = useState<HTMLDivElement | null>(null);
  const kept = useContext(PanelChoiceContext);
  const own = useState<boolean | null>(null);

  // A call made before the document is shown waits for it, and ends with the session.
  const waiting = useRef(new Set<() => void>());
  useEffect(() => {
    const pending = waiting.current;
    return () => {
      for (const stop of pending) stop();
      pending.clear();
    };
  }, [session]);
  useImperativeHandle(handle, () => {
    const act = <T,>(pick: (c: Controllers) => T | undefined, run: (controller: T) => void) => {
      if (!session) return;
      // Unset while `whenControllers` runs: a controller already there is used before it returns.
      let stop: (() => void) | undefined;
      let done = false;
      stop = whenControllers(shownSession(session), pick, (c) => {
        done = true;
        if (stop) waiting.current.delete(stop);
        run(c);
      });
      if (!done) waiting.current.add(stop);
    };
    return {
      goToPage: (page) => act((c) => c.pages?.goTo, (goTo) => goTo(page)),
      goToHighlight: (id) => act((c) => c.highlights, (h) => h.goTo(id)),
    };
  }, [session]);

  // Block bodies: a host callback may return a value (`(s) => log.push(s)`),
  // which React would take for the effect's cleanup and call.
  useEffect(() => {
    onStatus?.(status);
  }, [status, onStatus]);
  // Nothing to count until a session is there; `PagesOf` reports from then on.
  useEffect(() => {
    if (!session) onPages?.(null);
  }, [session, onPages]);

  const pending = !file.source;
  const { locale, waiting: unworded } = useViewerContext();
  return (
    // `data-phase`: the session's phase, for a host's styles and tests.
    <div ref={setBody} className={`exav-viewer-body${className ? ` ${className}` : ""}`} dir={locale === undefined ? undefined : languageDirection(locale)} data-waiting={unworded || undefined} data-phase={pending ? "pending" : status.phase}>
      <div className="exav-viewer-main">
        {chrome === "default" && <div ref={setBars} className="exav-viewer-bars" />}
        {/* The overlays cover the stage, never the bars above it. */}
        <div className="exav-viewer-stage">
          {/* What is drawn has its own direction, and scrolls from its left. */}
          <div ref={ref} className="exav-viewer-surface" dir="ltr" />
          {pending && file.placeholder && <Piece name="Placeholder" props={{ state: file.placeholder.state, label: file.placeholder.label }} />}
          {pending && !file.placeholder && <Piece name="Placeholder" props={{ state: "unavailable" }} />}
          {chrome === "default" && session && <Layer session={session} depth={0} rails={rails} bars={bars} findKeyOn={findKey ? body : null} sidePanel={kept ?? own} />}
          {typeof children === "function" ? children({ session, status, controllers }) : children}
        </div>
      </div>
      {chrome === "default" && <div ref={setRails} className="exav-viewer-rails" />}
      {session && onPages && <PagesOf session={session} onPages={onPages} />}
    </div>
  );
}
