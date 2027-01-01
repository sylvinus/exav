/**
 * The default pieces of the UI. Each one can be replaced through
 * `ViewerProvider`'s `components`; a replacement receives the default it
 * replaces as `Default`, to wrap it rather than rewrite it.
 */
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ComponentProps, type ComponentType, type ReactNode } from "react";

import type { Store } from "../core/store.js";
import type {
  ArchiveController,
  AttachmentsController,
  DocumentComment,
  DragController,
  FindController,
  FormatId,
  GroundController,
  LayersController,
  LayoutsController,
  CommentsController,
  OutlineController,
  PagesController,
  PicturesController,
  Selection,
  SheetsController,
  Status,
  StoreysController,
  Warning,
  ZoomController,
} from "../core/types.js";
import { folderOf } from "../archive/names.js";
import { errorKey } from "../core/messages.js";
import { clipText, shownName, shownPassage } from "../core/names.js";
import { printPictures } from "../core/print.js";
import { passwordForm, type PasswordForm } from "../core/password-form.js";
import { useViewerContext } from "./context.js";
import { useFullscreen, usePanel, useStore, type PanelInfo } from "./hooks.js";
import { ArrowLeft, ChevronLeft, ChevronRight, Close, Download, FileIcon, PaperclipIcon, FolderIcon, FullscreenExitIcon, FullscreenIcon, Hand, LayersIcon, ListIcon, Minus, CommentsIcon, PanelClose, Plus, Printer, ResetIcon, SearchIcon, Spinner, TextCursor } from "./icons.js";
import { PresentToggle, type PresentToggleProps } from "./present.js";
import type { MessageKey } from "./messages.js";
import { ElementDetailsView } from "./element-details.js";
import { FindBox } from "./find-box.js";
import { PartInfo } from "./part-info.js";

type Overridable<P> = ComponentType<P & { Default: ComponentType<P> }>;

export interface ShellProps {
  open: boolean;
  onClose: () => void;
  /** The dialog's accessible name: the file's title. */
  title: ReactNode;
  width: "full" | "page";
  children: ReactNode;
}
export interface StatusOverlayProps {
  status: Status;
  format: FormatId | null;
}
export interface PlaceholderProps {
  state: "pending" | "unavailable";
  label?: string;
}
export interface PageBoxProps {
  pages: PagesController;
}
export interface OutlineRailProps {
  /** Absent for slides and sheets, whose panel has the search alone. */
  outline?: OutlineController;
  comments?: CommentsController;
  /** The search of the document's text, above the sections. */
  find?: FindController;
  /** PDF: the document's layers, above the sections. */
  layers?: LayersController;
  /** PDF: the files inside the document, above the sections. */
  attachments?: AttachmentsController;
}
export interface DrawingRailProps {
  layers?: LayersController;
  storeys?: StoreysController;
  layouts?: LayoutsController;
  ground?: GroundController;
  selection?: Store<Selection | null>;
  /** DWG and DXF: the search of the drawing's text. */
  find?: FindController;
  /** STL, OBJ, PLY and glTF: the part's size, surface, volume and edges. */
  info?: Store<Record<string, number>>;
  /** What `info`'s units depend on. */
  format?: FormatId | null;
}
export interface SlidePagerProps {
  pages: PagesController;
}
export interface SheetTabsProps {
  sheets: SheetsController;
}
export interface SlideNotesProps {
  pages: PagesController;
}
export interface PrintButtonProps {
  pictures: PicturesController;
  pages: PagesController | undefined;
}
export interface CellBarProps {
  sheets: SheetsController;
}
export interface ArchiveListProps {
  archive: ArchiveController;
}
export interface ArchiveBackProps {
  archive: ArchiveController;
  name: string;
}
export interface WarningsProps {
  warnings: readonly Warning[];
}
export interface ZoomControlsProps {
  zoom: ZoomController;
}
export interface DragToggleProps {
  drag: DragController;
}
export type FullscreenToggleProps = Record<string, never>;
export interface PanelToggleProps extends PanelInfo {
  open: boolean;
  toggle: () => void;
}
export interface CommentsToggleProps {
  open: boolean;
  toggle: () => void;
}

export interface ViewerComponents {
  /** The dialog itself: a native `<dialog>` by default. */
  Shell: Overridable<ShellProps>;
  /** Opaque cover over the surface while loading, converting, empty or failed. */
  StatusOverlay: Overridable<StatusOverlayProps>;
  Placeholder: Overridable<PlaceholderProps>;
  /** PDF sections. */
  OutlineRail: Overridable<OutlineRailProps>;
  /** A PDF that numbers its pages itself: its labels, and the box to go to one. */
  PageBox: Overridable<PageBoxProps>;
  /** CAD and IFC: layouts (when more than one), selection, ground, layers. */
  DrawingRail: Overridable<DrawingRailProps>;
  /** PPTX: "Slide 2 / 9" with prev and next. */
  SlidePager: Overridable<SlidePagerProps>;
  /** XLSX: a tab per sheet, below it, when there are several. */
  SheetTabs: Overridable<SheetTabsProps>;
  /** XLSX: the selected cell, above the sheet: where it is, its formula or all it holds. */
  CellBar: Overridable<CellBarProps>;
  ArchiveList: Overridable<ArchiveListProps>;
  ArchiveBack: Overridable<ArchiveBackProps>;
  /** What is missing from the picture (a drawing's external references). */
  Warnings: Overridable<WarningsProps>;
  /** Zoom out, zoom in, and back to the opening view once zoomed, for a mouse (shown for a fine pointer only: a touch screen pinches). */
  ZoomControls: Overridable<ZoomControlsProps>;
  /** PPTX: the speaker notes of the slide shown, folded, below it. */
  SlideNotes: Overridable<SlideNotesProps>;
  /** Draws the pages (of a workbook, the sheet shown) and opens the browser's print dialog. Not for 3D. */
  PrintButton: Overridable<PrintButtonProps>;
  /** PPTX: the slides alone, full screen. Not shown where the browser has no full screen. */
  PresentToggle: Overridable<PresentToggleProps>;
  /** The viewer's box, full screen and back. Not shown where the browser has no full screen. */
  FullscreenToggle: Overridable<FullscreenToggleProps>;
  /** Folds and unfolds the side panel (sections, layers), beside the zoom buttons. Shown on a touch screen too. */
  PanelToggle: Overridable<PanelToggleProps>;
  /** Word: lists the comments in the side panel and marks their text, or neither. There when the file has comments. */
  CommentsToggle: Overridable<CommentsToggleProps>;
  /** A PDF zoomed past the viewer: drag to move the page, or to select text. */
  DragToggle: Overridable<DragToggleProps>;
}

/** Renders the host's override of `name` if there is one, the default otherwise. */
export function Piece<K extends keyof ViewerComponents>({ name, props }: { name: K; props: Omit<ComponentProps<ViewerComponents[K]>, "Default"> }) {
  const { components } = useViewerContext();
  const Default = DEFAULTS[name] as ComponentType<any>;
  const Override = components[name] as ComponentType<any> | undefined;
  return Override ? <Override {...props} Default={Default} /> : <Default {...props} />;
}

// ── Shell ────────────────────────────────────────────────────────────────────

function Shell({ open, onClose, title, width, children }: ShellProps) {
  const id = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const ref = useCallback((el: HTMLDialogElement) => {
    dialog.current = el;
    return () => {
      dialog.current = null;
      // Before it leaves the page: `close` gives the focus back to what had it, a removal does not.
      el.close();
    };
  }, []);
  useLayoutEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal();
  });
  if (!open) return null;
  return (
    <dialog
      ref={ref}
      className={`exav-viewer-dialog exav-viewer-dialog-${width}`}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div id={id} hidden>
        {title}
      </div>
      {children}
    </dialog>
  );
}

// ── Status ───────────────────────────────────────────────────────────────────

function statusMessage(status: Status, format: FormatId | null, t: (k: MessageKey, v?: Record<string, string | number>) => string): { text: string; tone: "busy" | "error" | "plain" } | null {
  const model = format === "ifc" || format === "step" || format === "stl" || format === "obj" || format === "ply" || format === "gltf" || format === "3mf";
  switch (status.phase) {
    case "ready":
    // A form, not a message (`PasswordAsk`).
    case "password":
      return null;
    case "loading":
      // A player shows its own controls at once.
      if (format === "video" || format === "audio") return null;
      // A model is read and drawn as "the model".
      if (model && (status.step === undefined || status.step === "read" || status.step === "render")) return { text: status.label ?? t("loading_model"), tone: "busy" };
      return { text: status.label ?? (status.step ? t(`step_${status.step}`) : t("loading")), tone: "busy" };
    case "converting":
      return {
        text: status.label ?? (status.step ? t(`step_${status.step}`) : t("converting_model", { percent: Math.round((status.progress ?? 0) * 100) })),
        tone: "busy",
      };
    case "empty":
      return { text: t("empty_model"), tone: "plain" };
    case "error": {
      const code = status.error.code;
      const key = errorKey(code);
      // A host's own code, which its table does not word: the generic message, not the key.
      const worded = t(key);
      return { text: status.error.message ?? (worded === key ? t("error_file") : worded), tone: "error" };
    }
  }
}

/** The question for a document's password (`core/password-form.ts`), over the surface. */
function PasswordAsk({ wrong, reply }: { wrong: boolean; reply: (password: string) => void }) {
  const { t } = useViewerContext();
  const host = useRef<HTMLDivElement>(null);
  const form = useRef<PasswordForm>(null);
  // Not made again for a new `t`: a host's inline `translate` is one on each render, and would empty the input.
  const words = useRef(t);
  words.current = t;
  useEffect(() => {
    const made = passwordForm(words.current, wrong, reply);
    form.current = made;
    host.current!.append(made.element);
    made.focus();
    return () => made.element.remove();
  }, [wrong, reply]);
  useEffect(() => form.current?.localize(t), [t]);
  return <div ref={host} className="exav-viewer-status exav-viewer-status-plain" />;
}

function StatusOverlay({ status, format }: StatusOverlayProps) {
  const { t } = useViewerContext();
  // Without a `reply`, the surface asks by itself (a sandboxed frame): nothing covers it.
  if (status.phase === "password" && status.reply) return <PasswordAsk wrong={!!status.wrong} reply={status.reply} />;
  const m = statusMessage(status, format, t);
  if (!m) return null;
  // A step that counts shows a bar; the stock "preparing the model" says its percentage.
  const share = (status.phase === "loading" || status.phase === "converting") && status.step && status.progress !== undefined ? status.progress : null;
  return (
    <div className={`exav-viewer-status exav-viewer-status-${m.tone}`} aria-live="polite">
      {m.tone === "busy" && <Spinner />}
      <p>{m.text}</p>
      {share !== null && (
        <div className="exav-viewer-progress">
          <div role="progressbar" aria-label={m.text} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(share * 100)}>
            <div style={{ width: `${share * 100}%` }} />
          </div>
        </div>
      )}
    </div>
  );
}

function Placeholder({ state, label }: PlaceholderProps) {
  const { t } = useViewerContext();
  return (
    <div className="exav-viewer-status exav-viewer-status-plain" aria-live="polite">
      {state === "pending" && <Spinner />}
      <p>{state === "pending" ? (label ?? t("drawing")) : (label ?? t("unavailable_offline"))}</p>
    </div>
  );
}

// ── Rails ────────────────────────────────────────────────────────────────────

function Rail({ title, hideLabel, icon, children }: { title: string; hideLabel: string; icon: ReactNode; children: ReactNode }) {
  const id = useId();
  const { open } = usePanel({ title, hideLabel, icon, controls: id });
  // Unmounted when folded, not hidden: a `display: flex` beats `[hidden]`.
  if (!open) return null;
  return (
    <nav id={id} className="exav-viewer-rail" aria-label={title}>
      <div className="exav-viewer-rail-head">
        <span className="exav-viewer-rail-title">{title}</span>
      </div>
      {children}
    </nav>
  );
}

/** A PDF's find box: folding the panel closes it, which stops the search. */
function DocumentFind({ find }: { find: FindController }) {
  const { t } = useViewerContext();
  useEffect(() => () => find.setQuery(""), [find]);
  return <FindBox find={find} label={t("find_label_document")} />;
}

/**
 * The comments by page: each leads to its place and opens its box. Following
 * them is what reads them, so a folded panel reads nothing.
 */
function CommentList({ comments }: { comments: CommentsController }) {
  const { t } = useViewerContext();
  const state = useStore(comments);
  if (!state) return null;
  if (state.items.length === 0) {
    // Only a list that was, or is to be, asked for says that it has nothing yet.
    if (!state.ask && !state.asked) return null;
    return (
      <div className="exav-viewer-rail-section exav-viewer-comments">
        {state.ask ? (
          <button type="button" className="exav-viewer-comment-entry" onClick={() => comments.read()}>
            {t("comments_show")}
          </button>
        ) : (
          <p className="exav-viewer-muted">{t(state.reading ? "comments_reading" : "comments_none")}</p>
        )}
      </div>
    );
  }
  const pages = new Map<number, DocumentComment[]>();
  for (const comment of state.items) {
    const list = pages.get(comment.page);
    if (list) list.push(comment);
    else pages.set(comment.page, [comment]);
  }
  return (
    <div className="exav-viewer-rail-section exav-viewer-rail-scroll exav-viewer-comments">
      <p className="exav-viewer-comments-title">{t("comments")}</p>
      {[...pages].map(([page, list]) => (
        <div key={page} role="group" aria-label={t("comments_page", { page })}>
          <p className="exav-viewer-muted">{t("comments_page", { page })}</p>
          {list.map((n) => {
            const words = clipText(n.text.replace(/\s+/g, " "), 80);
            return (
              <button key={n.id} type="button" className="exav-viewer-comment-entry" data-resolved={n.resolved} aria-current={state.open === n.id ? "true" : undefined} onClick={() => comments.open(n.id)}>
                <span className="exav-viewer-comment-author" dir="auto">
                  {n.author || t("comment")}
                </span>
                {words && <span dir="auto"> {words}</span>}
                {n.file !== undefined && <span className="exav-viewer-comment-file"> {t("comment_file", { name: n.file })}</span>}
                {n.resolved && <span className="exav-viewer-comment-resolved"> {t("comment_resolved")}</span>}
              </button>
            );
          })}
        </div>
      ))}
      {state.capped && <p className="exav-viewer-muted">{t("comments_more")}</p>}
    </div>
  );
}

/** The files inside a PDF: a press on a name shows it, the other button saves it. */
function AttachmentList({ attachments }: { attachments: AttachmentsController }) {
  const { t } = useViewerContext();
  const s = useStore(attachments);
  if (!s?.items.length) return null;
  return (
    <div className="exav-viewer-rail-section exav-viewer-rail-scroll exav-viewer-attachments">
      <p className="exav-viewer-comments-title">{t("attachments")}</p>
      <ul>
        {s.items.map((file) => {
          const name = shownName(file.name);
          return (
            <li key={file.id}>
              <div className="exav-viewer-attachment">
                <button type="button" className="exav-viewer-comment-entry" disabled={s.opening !== null && s.opening !== file.id} onClick={() => void attachments.open(file.id)}>
                  <span className="exav-viewer-truncate" title={name}>
                    {name}
                  </span>
                  {file.size !== undefined && <span className="exav-viewer-muted">{formatBytes(file.size)}</span>}
                </button>
                <button type="button" className="exav-viewer-icon-button" aria-label={t("attachment_save", { name })} title={t("attachment_save", { name })} disabled={s.opening !== null && s.opening !== file.id} onClick={() => void attachments.save(file.id)}>
                  {s.opening === file.id ? <Spinner /> : <Download />}
                </button>
              </div>
              {s.failed?.id === file.id && (
                <p className="exav-viewer-muted" role="alert">
                  {t(s.failed.key)}
                </p>
              )}
            </li>
          );
        })}
      </ul>
      {s.capped && <p className="exav-viewer-muted">{t("attachments_more")}</p>}
    </div>
  );
}

function OutlineRail({ outline, find, comments, layers, attachments }: OutlineRailProps) {
  const { t } = useViewerContext();
  const entries = useStore(outline) ?? [];
  // A rail of one entry only jumps to where the reader already is.
  const sections = entries.length >= 2;
  const files = !!useStore(attachments)?.items.length;
  if (!sections && !find && !comments && !layers && !files) return null;
  // A document with files and no sections has the paperclip on its panel.
  const [title, icon] = sections ? (["sections", <ListIcon key="i" />] as const) : files ? (["attachments", <PaperclipIcon key="i" />] as const) : (["find_label_document", <SearchIcon key="i" />] as const);
  return (
    <Rail title={t(title)} hideLabel={t(sections ? "sections_hide" : "panel_hide")} icon={icon}>
      {attachments && <AttachmentList attachments={attachments} />}
      {find && <DocumentFind find={find} />}
      {comments && <CommentList comments={comments} />}
      {layers && <LayerList layers={layers} />}
      {sections && (
        <div className="exav-viewer-rail-scroll exav-viewer-outline">
          {entries.map((e, i) => (
            <button
              key={`${e.page}:${e.title}:${i}`}
              type="button"
              className={`exav-viewer-outline-entry${e.depth === 0 ? " exav-viewer-outline-top" : ""}`}
              style={{ paddingLeft: `${e.depth * 12 + 8}px` }}
              onClick={() => outline?.goTo(e)}
            >
              {shownName(e.title)}
            </button>
          ))}
        </div>
      )}
    </Rail>
  );
}

/**
 * The page in view out of how many ("4 of 210"), with the file's own number
 * where it has one ("iv, 4 of 210"), and a box that takes either. Where the
 * pages controller cannot go to one, or there is a single unlabelled page,
 * nothing.
 */
function PageBox({ pages }: PageBoxProps) {
  const { t } = useViewerContext();
  const p = useStore(pages);
  const [typed, setTyped] = useState<string | null>(null);
  /** What was typed last and named no page, said to a screen reader. */
  const [missed, setMissed] = useState("");
  const input = useRef<HTMLInputElement>(null);
  // The label, selected as soon as it is in the box, so that typing replaces it.
  const editing = typed !== null;
  useLayoutEffect(() => {
    if (editing) input.current?.select();
  }, [editing]);
  /** The press that focused the box: its release would undo the selection. */
  const focusing = useRef(false);
  if (!p || p.unit !== "page" || !pages.goToLabel || (p.label === undefined && p.total < 2)) return null;
  const label = p.label === undefined ? String(p.current) : shownName(p.label) || String(p.current);
  const values = { label, current: p.current, total: p.more ? `${p.total}+` : p.total };
  return (
    <div className="exav-viewer-tool-group" role="group">
      <input
        type="text"
        className="exav-viewer-find-input exav-viewer-page-box"
        aria-label={t("page_box")}
        autoComplete="off"
        spellCheck={false}
        ref={input}
        value={typed ?? t(p.label === undefined ? "page_plain" : "page_labelled", values)}
        onFocus={() => {
          setTyped(label);
          setMissed("");
        }}
        onMouseDown={(e) => void (focusing.current = document.activeElement !== e.currentTarget)}
        onMouseUp={(e) => {
          if (focusing.current) e.preventDefault();
          focusing.current = false;
        }}
        onChange={(e) => setTyped(e.target.value)}
        onBlur={() => setTyped(null)}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            const text = e.currentTarget.value;
            void Promise.resolve(pages.goToLabel!(text)).then((found) => {
              if (found === false) setMissed(t("page_none", { page: clipText(shownName(text), 40) }));
            });
            e.currentTarget.blur();
          } else if (e.key === "Escape") {
            // The dialog closes on Escape: this one only leaves the box.
            e.preventDefault();
            e.stopPropagation();
            e.currentTarget.blur();
          }
        }}
      />
      <span className="exav-viewer-sr" role="status">
        {missed}
      </span>
    </div>
  );
}

/** A storey's elevation in metres: "+3.2 m", "0 m", "-1.5 m". */
function formatElevation(metres: number): string {
  const text = String(Math.round(metres * 100) / 100);
  return `${metres > 0 ? "+" : ""}${text} m`;
}

function DrawingRail({ layers, storeys, layouts, ground, selection, find, info, format }: DrawingRailProps) {
  const { t } = useViewerContext();
  const layerState = useStore(layers);
  const storeyState = useStore(storeys);
  const layoutState = useStore(layouts);
  const groundState = useStore(ground);
  const selected = useStore(selection);
  const infoState = useStore(info);
  const categories = layerState?.kind === "categories";
  // A model of one part (STL, OBJ, PLY, glTF) has only its figures.
  const part = info && !layers && !layouts && !storeys;
  return (
    <Rail title={t(categories ? "model_panel" : part ? "part_panel" : "drawing_panel")} hideLabel={t("panel_hide")} icon={<LayersIcon />}>
      {find && <FindBox find={find} />}
      {info && infoState && infoState.triangles !== undefined && infoState.triangles + (infoState.points ?? 0) > 0 && <PartInfo info={infoState} format={format} />}
      {layouts && layoutState && layoutState.items.length > 1 && (
        <div className="exav-viewer-rail-section">
          <p className="exav-viewer-rail-label">{t("layouts")}</p>
          <div className="exav-viewer-layouts">
            {layoutState.items.map((l) => (
              <button
                key={l.id}
                type="button"
                className={`exav-viewer-row${l.id === layoutState.current ? " exav-viewer-row-current" : ""}`}
                aria-current={l.id === layoutState.current}
                onClick={() => void layouts.select(l.id)}
              >
                <span className="exav-viewer-truncate" title={l.isModel ? t("model_space") : shownName(l.name)}>
                  {l.isModel ? t("model_space") : shownName(l.name)}
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
      {selection && (
        <div className="exav-viewer-rail-section">
          <p className="exav-viewer-rail-label">{t("selection")}</p>
          {selected ? (
            <>
              <p className="exav-viewer-truncate exav-viewer-strong" title={shownName(selected.name)}>
                {shownName(selected.name) || t("selection_unnamed")}
              </p>
              <p className="exav-viewer-truncate exav-viewer-muted" title={shownName(selected.category)}>
                {shownName(selected.category)}
              </p>
              {selected.storey && (
                <p className="exav-viewer-truncate exav-viewer-muted" title={shownName(selected.storey)}>
                  {shownName(selected.storey)}
                </p>
              )}
              <ElementDetailsView selection={selected} />
            </>
          ) : (
            <p className="exav-viewer-faint">{t("selection_none")}</p>
          )}
        </div>
      )}
      {ground && groundState && (
        <div className="exav-viewer-rail-section exav-viewer-rail-inline">
          <p className="exav-viewer-rail-label">{t("background")}</p>
          <div className="exav-viewer-segmented">
            {(["light", "dark"] as const).map((g) => (
              <button key={g} type="button" aria-pressed={groundState === g} onClick={() => ground.set(g)}>
                {t(`background_${g}`)}
              </button>
            ))}
          </div>
        </div>
      )}
      {storeys && storeyState && storeyState.items.length > 0 && (
        <>
          <div className="exav-viewer-rail-section exav-viewer-rail-inline">
            <p className="exav-viewer-rail-label">{t("storeys")}</p>
            <span className="exav-viewer-layer-all">
              <button type="button" onClick={() => storeys.setAll(true)}>
                {t("layers_all")}
              </button>
              <button type="button" onClick={() => storeys.setAll(false)}>
                {t("layers_none")}
              </button>
            </span>
          </div>
          <div className="exav-viewer-rail-scroll exav-viewer-storeys">
            {storeyState.items.map((s) => (
              <label key={s.id} className="exav-viewer-layer">
                <input type="checkbox" checked={s.visible} onChange={(e) => storeys.setVisible(s.id, e.target.checked)} />
                <span className={`exav-viewer-truncate${s.visible ? "" : " exav-viewer-faint"}`} title={shownName(s.name)}>
                  {shownName(s.name)}
                </span>
                {s.elevation !== null && <span className="exav-viewer-muted">{formatElevation(s.elevation)}</span>}
              </label>
            ))}
          </div>
        </>
      )}
      {layers && <LayerList layers={layers} heading={format === "step" ? "parts" : undefined} />}
    </Rail>
  );
}

/** How far one level of a PDF's layer list is indented, past which it is not. */
const LAYER_INDENT = 0.75;
const LAYER_LEVELS = 8;

/** The layers with their checkboxes, and a PDF's headings, nesting and locked ones. Nothing for none. */
function LayerList({ layers, heading }: { layers: LayersController; heading?: MessageKey }) {
  const { t } = useViewerContext();
  const state = useStore(layers);
  if (!state || state.items.length === 0) return null;
  const indent = (level = 0) => (level ? { marginInlineStart: `${Math.min(level, LAYER_LEVELS) * LAYER_INDENT}rem` } : undefined);
  return (
    <>
      <div className="exav-viewer-rail-section exav-viewer-rail-inline">
        <p className="exav-viewer-rail-label">{t(heading ?? (state.kind === "categories" ? "categories" : "layers"))}</p>
        <span className="exav-viewer-layer-all">
          <button type="button" onClick={() => layers.setAll(true)}>
            {t("layers_all")}
          </button>
          <button type="button" onClick={() => layers.setAll(false)}>
            {t("layers_none")}
          </button>
        </span>
      </div>
      <div className="exav-viewer-rail-scroll exav-viewer-layers">
        {state.items.map((l) =>
          l.heading ? (
            <p key={l.id} className="exav-viewer-rail-label exav-viewer-truncate" style={indent(l.level)}>
              {shownName(l.name)}
            </p>
          ) : (
            <label key={l.id} className="exav-viewer-layer" style={indent(l.level)}>
              <input type="checkbox" checked={l.visible} disabled={l.locked} onChange={(e) => layers.setVisible(l.id, e.target.checked)} />
              {l.color && <span className="exav-viewer-swatch" style={{ background: l.color }} aria-hidden="true" />}
              <span className={`exav-viewer-truncate${l.visible ? "" : " exav-viewer-faint"}`} title={shownName(l.name)}>
                {shownName(l.name)}
              </span>
            </label>
          ),
        )}
      </div>
    </>
  );
}

// ── Floating pieces ──────────────────────────────────────────────────────────

function SlidePager({ pages }: SlidePagerProps) {
  const { t } = useViewerContext();
  const p = useStore(pages);
  if (!p || p.unit !== "slide" || p.total < 2) return null;
  return (
    <div className="exav-viewer-pager">
      <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-round" onClick={() => void pages.prev?.()} aria-label={t("prev")}>
        <ChevronLeft />
      </button>
      <span aria-live="polite">{t("slide_of", { current: p.current, total: p.total })}</span>
      <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-round" onClick={() => void pages.next?.()} aria-label={t("next")}>
        <ChevronRight />
      </button>
    </div>
  );
}

function SheetTabs({ sheets }: SheetTabsProps) {
  const { t } = useViewerContext();
  const s = useStore(sheets);
  if (!s || s.items.length < 2) return null;
  return (
    <div className="exav-viewer-sheet-tabs" role="tablist" aria-label={t("sheets")}>
      {s.items.map((sheet) => (
        <button
          key={sheet.index}
          type="button"
          role="tab"
          aria-selected={sheet.index === s.current}
          className="exav-viewer-sheet-tab"
          data-hidden={sheet.hidden}
          style={sheet.color ? { boxShadow: `inset 0 3px ${sheet.color}` } : undefined}
          title={sheet.hidden ? t("sheet_hidden", { name: shownName(sheet.name) }) : shownName(sheet.name)}
          onClick={() => void sheets.select(sheet.index)}
        >
          {sheet.hidden ? t("sheet_hidden", { name: shownName(sheet.name) }) : shownName(sheet.name)}
        </button>
      ))}
    </div>
  );
}

function SlideNotes({ pages }: SlideNotesProps) {
  const { t } = useViewerContext();
  const notes = useStore(pages)?.notes;
  const box = useRef<HTMLDetailsElement>(null);
  // Kept from slide to slide, also over one without notes.
  const [open, setOpen] = useState(false);
  const there = !!notes;
  // The pager and the tools float above it.
  useLayoutEffect(() => {
    const el = box.current;
    const stage = el?.parentElement;
    if (!el || !stage || typeof ResizeObserver !== "function") return undefined;
    const observer = new ResizeObserver(() => stage.style.setProperty("--exav-viewer-notes-height", `${el.offsetHeight}px`));
    observer.observe(el);
    return () => {
      observer.disconnect();
      stage.style.removeProperty("--exav-viewer-notes-height");
    };
  }, [there]);
  if (!notes) return null;
  return (
    <details ref={box} className="exav-viewer-slide-notes" open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{t("slide_notes")}</summary>
      <div tabIndex={0}>{shownPassage(notes)}</div>
    </details>
  );
}

function PrintButton({ pictures, pages }: PrintButtonProps) {
  const { t } = useViewerContext();
  const s = useStore(pictures);
  const p = useStore(pages);
  const [job, setJob] = useState<{ stop: AbortController; done: number; total: number } | null>(null);
  const [failed, setFailed] = useState(false);
  const running = useRef<AbortController | null>(null);
  useEffect(() => {
    setFailed(false);
    return () => running.current?.abort();
  }, [pictures]);
  // A 3D view has no page, and neither has a video.
  if (!s?.count || s.space === "camera" || s.space === "frame") return null;
  const print = async () => {
    if (running.current) return running.current.abort();
    const stop = new AbortController();
    running.current = stop;
    setFailed(false);
    setJob({ stop, done: 0, total: 0 });
    const done = await printPictures(pictures, { signal: stop.signal, onProgress: (done, total) => setJob({ stop, done, total }) }).catch((error: unknown) => {
      console.warn("viewer: could not print", error);
      return false;
    });
    running.current = null;
    setJob(null);
    setFailed(!done && !stop.signal.aborted);
  };
  const label = job ? t("print_cancel") : t("print");
  return (
    <>
      {(job || failed) && (
        <span className="exav-viewer-print-state" role="status">
          {failed ? t("print_failed") : job!.total ? `${job!.done} / ${job!.total}` : "…"}
        </span>
      )}
      {/* The first pages of a document still being laid out are not all of it. */}
      <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" disabled={p?.more === true} aria-pressed={job ? true : undefined} onClick={() => void print()} aria-label={label} title={label}>
        {job ? <Close /> : <Printer />}
      </button>
    </>
  );
}

function CellBar({ sheets }: CellBarProps) {
  const { t } = useViewerContext();
  // Empty at first: a bar that came later would move the sheet down.
  const s = useStore(sheets)?.selected ?? { range: "", text: "", formula: undefined, copies: true };
  return (
    <div className="exav-viewer-cell-bar" role="group" aria-label={t("sheet_cell")}>
      <span className="exav-viewer-cell-range">{s.range}</span>
      {/* Focusable, to scroll and select a long one by the keyboard. */}
      <div className="exav-viewer-cell-content" tabIndex={0}>
        {s.formula === undefined ? shownPassage(s.text) : `=${shownPassage(s.formula)}`}
      </div>
      {!s.copies && (
        <span className="exav-viewer-cell-limit" role="status">
          {t("sheet_copy_limit")}
        </span>
      )}
    </div>
  );
}

function Warnings({ warnings }: WarningsProps) {
  const { t } = useViewerContext();
  // Dismissed for these warnings: another file's, or a new reading of this
  // one's, are new values and show again.
  const [dismissed, setDismissed] = useState<WarningsProps["warnings"] | null>(null);
  if (warnings.length === 0 || warnings === dismissed) return null;
  return (
    <div className="exav-viewer-warnings" role="status">
      <div>
        {warnings.map((w) => (
          <p key={w.key}>
            {t(`warning_${w.key}` as MessageKey, { count: w.count })}
            {w.names && w.names.length > 0 && <span className="exav-viewer-warning-names"> {w.names.map(shownName).join(", ")}</span>}
          </p>
        ))}
      </div>
      <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" onClick={() => setDismissed(warnings)} aria-label={t("close")} title={t("close")}>
        <Close />
      </button>
    </div>
  );
}

// ── Zoom and drag ────────────────────────────────────────────────────────────

/** One press of a zoom button multiplies the scale by this, or divides. */
const ZOOM_STEP = 1.25;

function ZoomControls({ zoom }: ZoomControlsProps) {
  const { t } = useViewerContext();
  const state = useStore(zoom);
  if (!state) return null;
  const { scale, min, max } = state;
  return (
    <div className="exav-viewer-tool-group" data-pointer-only role="group">
      {/* First, as the tools are anchored at the right: the other buttons stay where they are as this one comes and goes. Nothing to go back to while the view is the one the file opened in. */}
      {Math.abs(scale - 1) > FIT_TOLERANCE && (
        <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" onClick={() => zoom.fit()} aria-label={t("zoom_fit")} title={t("zoom_fit")}>
          <ResetIcon />
        </button>
      )}
      <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" onClick={() => zoom.setScale(scale / ZOOM_STEP)} disabled={scale <= min} aria-label={t("zoom_out")} title={t("zoom_out")}>
        <Minus />
      </button>
      <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" onClick={() => zoom.setScale(scale * ZOOM_STEP)} disabled={scale >= max} aria-label={t("zoom_in")} title={t("zoom_in")}>
        <Plus />
      </button>
    </div>
  );
}

/** A zoom within this of 1 is the fitted view (a drawing's scale is a ratio of floats). */
const FIT_TOLERANCE = 0.01;

function PanelToggle({ open, title, hideLabel, icon, controls, toggle }: PanelToggleProps) {
  const label = open ? hideLabel : title;
  return (
    <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" onClick={toggle} aria-expanded={open} aria-controls={controls} aria-label={label} title={label}>
      {open ? <PanelClose /> : icon}
    </button>
  );
}

function CommentsToggle({ open, toggle }: CommentsToggleProps) {
  const { t } = useViewerContext();
  const label = t("comments_show");
  return (
    <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" onClick={toggle} aria-pressed={open} aria-label={label} title={label}>
      <CommentsIcon />
    </button>
  );
}

function FullscreenToggle(_: FullscreenToggleProps) {
  const { t } = useViewerContext();
  const button = useRef<HTMLButtonElement>(null);
  const { supported, active, toggle } = useFullscreen(() => button.current?.closest<HTMLElement>(".exav-viewer-body") ?? null);
  if (!supported) return null;
  const label = t(active ? "fullscreen_exit" : "fullscreen");
  const press = () => {
    toggle();
    // The arrow keys then turn the document's pages, not a dialog's files.
    if (!active) button.current?.closest(".exav-viewer-body")?.querySelector<HTMLElement>(".exav-viewer-surface :is([tabindex='0'], iframe)")?.focus({ preventScroll: true });
  };
  return (
    <button ref={button} type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" data-pointer-only onClick={press} aria-label={label} title={label}>
      {active ? <FullscreenExitIcon /> : <FullscreenIcon />}
    </button>
  );
}

function DragToggle({ drag }: DragToggleProps) {
  const { t } = useViewerContext();
  const state = useStore(drag);
  // Nothing to choose while the page fits: a drag selects.
  if (!state?.available) return null;
  return (
    <div className="exav-viewer-tool-group" data-pointer-only role="group">
      <button
        type="button"
        className="exav-viewer-icon-button exav-viewer-icon-button-small"
        onClick={() => drag.choose("pan")}
        aria-pressed={state.mode === "pan"}
        aria-label={t("drag_pan")}
        title={t("drag_pan")}
      >
        <Hand />
      </button>
      <button
        type="button"
        className="exav-viewer-icon-button exav-viewer-icon-button-small"
        onClick={() => drag.choose("select")}
        aria-pressed={state.mode === "select"}
        aria-label={t("drag_select")}
        title={t("drag_select")}
      >
        <TextCursor />
      </button>
    </div>
  );
}

// ── Archive ──────────────────────────────────────────────────────────────────

/** B, KB, MB, GB, TB, base 1024, one decimal below 10. */
export function formatBytes(n: number): string {
  if (n < 0) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i === 0 || v >= 10 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

/**
 * The member whose button, or whose "back", was pressed: the piece that takes
 * the place of the one pressed takes the focus. Not when the host opens one.
 */
const pressed = new WeakMap<ArchiveController, number>();

function ArchiveList({ archive }: ArchiveListProps) {
  const { t } = useViewerContext();
  const s = useStore(archive);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const at = pressed.get(archive);
    pressed.delete(archive);
    if (at !== undefined) list.current?.querySelector<HTMLElement>(`[data-member="${at}"]`)?.focus();
  }, [archive]);
  if (!s || s.opened) return null;
  const press = (index: number) => {
    pressed.set(archive, index);
    void archive.open(index);
  };
  return (
    <div ref={list} className="exav-viewer-archive">
      <p className="exav-viewer-archive-head">{s.total === undefined ? t("archive_members", { count: s.members.length }) : t("archive_partial", { shown: s.members.length, total: s.total })}</p>
      {s.refused && <p className="exav-viewer-archive-refused">{t(s.refused.key)}</p>}
      <ul className="exav-viewer-archive-list">
        {s.members.map((m) => {
          const name = shownName(m.name);
          const folder = folderOf(name);
          return (
            <li key={m.index}>
              {/* The one being opened stays enabled: disabled, it would lose the focus. */}
              <button type="button" data-member={m.index} className={`exav-viewer-member${m.encrypted ? " exav-viewer-member-locked" : ""}`} disabled={(s.opening !== null && s.opening !== m.index) || m.encrypted} onClick={() => press(m.index)}>
                {s.opening === m.index ? <Spinner /> : <FileIcon />}
                <span className="exav-viewer-member-name">
                  <span className="exav-viewer-truncate">{name.split("/").pop()}</span>
                  {folder && (
                    <span className="exav-viewer-member-folder exav-viewer-truncate">
                      <FolderIcon />
                      {folder}
                    </span>
                  )}
                </span>
                <span className="exav-viewer-member-size">{formatBytes(m.uncompressedSize)}</span>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function ArchiveBack({ archive, name }: ArchiveBackProps) {
  const { t } = useViewerContext();
  const s = useStore(archive);
  const of = s?.of;
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    // A file of an invoice or a PDF is opened by its button in the document or the panel.
    if (pressed.delete(archive) || archive.get().of !== undefined) button.current?.focus();
  }, [archive]);
  const back = () => {
    if (s?.opened) pressed.set(archive, s.opened.member.index);
    archive.back();
  };
  return (
    <div className="exav-viewer-archive-back">
      <button ref={button} type="button" onClick={back}>
        <ArrowLeft />
        {t(of === "invoice" ? "invoice_back" : of === "pdf" ? "pdf_back" : "archive_back")}
      </button>
      <span className="exav-viewer-truncate" title={shownName(name)}>
        {shownName(name)}
      </span>
    </div>
  );
}

const DEFAULTS: { [K in keyof ViewerComponents]: ComponentType<any> } = {
  Shell,
  StatusOverlay,
  Placeholder,
  OutlineRail,
  PageBox,
  DrawingRail,
  SlidePager,
  SheetTabs,
  CellBar,
  SlideNotes,
  PrintButton,
  PresentToggle,
  ArchiveList,
  ArchiveBack,
  Warnings,
  ZoomControls,
  DragToggle,
  FullscreenToggle,
  PanelToggle,
  CommentsToggle,
};
