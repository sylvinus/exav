/**
 * The files inside a PDF, listed for the side panel. One is opened in place of
 * the pages, as a member of an archive is, or saved. Nothing is read before it
 * is asked for.
 */
import { DEFAULT_PACKAGE_LIMITS } from "../core/detect.js";
import { saveFile } from "../core/save.js";
import { writable, type Store } from "../core/store.js";
import type { ArchiveController, ArchiveMember, AttachmentsController, AttachmentsState, RenderContext, Session, ViewerFile } from "../core/types.js";
import { PdfFileTooBig, type PdfFile, type PdfFiles } from "./files.js";

/** `maxAttachmentBytes` when the plugin gives none: what one file of an archive may take. */
export const DEFAULT_MAX_ATTACHMENT_BYTES = DEFAULT_PACKAGE_LIMITS.maxExtractedBytes;

export interface Attachments {
  controller: AttachmentsController;
  /** The files of another document. */
  follow(files: Store<PdfFiles> | undefined): void;
  resize(): void;
  destroy(): void;
}

export interface AttachmentsHost {
  /** Where an opened file is shown, over what is there. */
  host: HTMLElement;
  ctx: Pick<RenderContext, "file" | "detector" | "signal" | "mountNested">;
  /** 0: any size. */
  maxBytes: number;
  /** The file on screen, as an archive the UI can go back from; null when none is. */
  opened(archive: ArchiveController | null): void;
}

const EMPTY: AttachmentsState = { items: [], capped: false, opening: null, failed: null };

export function createAttachments({ host, ctx, maxBytes, opened }: AttachmentsHost): Attachments {
  const state = writable<AttachmentsState>(EMPTY);
  let files: readonly PdfFile[] = [];
  let unfollow = () => {};
  let nested: { session: Session; surface: HTMLElement; hidden: HTMLElement[] } | null = null;
  /** Moves on with each document: a read of the one before is dropped. */
  let generation = 0;
  let destroyed = false;

  const close = () => {
    if (!nested) return;
    const { session, surface, hidden } = nested;
    nested = null;
    opened(null);
    session.destroy();
    surface.remove();
    // Hidden by visibility, the pages kept their size and their scroll.
    for (const element of hidden) element.style.visibility = "";
  };

  const members = (): ArchiveMember[] => files.map((f, index) => ({ index, name: f.name, uncompressedSize: f.size ?? -1, encrypted: false }));

  /** Reads file `id` for `use`, one at a time, and says why it could not be. */
  const withBytes = async (id: number, use: (file: PdfFile, bytes: Uint8Array) => Promise<void> | void) => {
    const file = files[id];
    if (!file || state.get().opening !== null) return;
    const of = generation;
    state.update((s) => ({ ...s, opening: id, failed: null }));
    try {
      const bytes = await file.read(maxBytes);
      if (of === generation && !destroyed) await use(file, bytes);
    } catch (error) {
      console.warn("pdf: a file inside could not be read", error);
      if (of === generation && !destroyed) state.update((s) => ({ ...s, failed: { id, key: error instanceof PdfFileTooBig ? "attachment_too_big" : "archive_failed_member" } }));
    } finally {
      if (of === generation && !destroyed) state.update((s) => ({ ...s, opening: null }));
    }
  };

  const nameOf = (file: PdfFile, id: number) => file.name.split(/[/\\]/).pop() || `attachment-${id + 1}`;

  const controller: AttachmentsController = {
    ...state,
    open: (id) =>
      withBytes(id, async (packed, bytes) => {
        const name = nameOf(packed, id);
        const of = generation;
        const format = await ctx.detector.detectBytes(name, bytes, bytes.length, ctx.signal);
        if (of !== generation || destroyed) return;
        if (!format) {
          state.update((s) => ({ ...s, failed: { id, key: "archive_no_reader" } }));
          return;
        }
        close();
        const file: ViewerFile = { id: `${ctx.file.id}:${id}`, name, path: name, format, source: { bytes } };
        const hidden = [...host.children] as HTMLElement[];
        const surface = document.createElement("div");
        surface.className = "exav-viewer-archive-member";
        host.append(surface);
        for (const element of hidden) element.style.visibility = "hidden";
        const session = ctx.mountNested(surface, file);
        nested = { session, surface, hidden };
        const list = members();
        opened({
          ...writable({ members: list, opening: null, opened: { member: list[id]!, file, session }, refused: null, of: "pdf" as const }),
          open: async () => {},
          back: close,
        });
      }),
    save: (id) => withBytes(id, (packed, bytes) => saveFile(nameOf(packed, id), bytes, "pdf")),
  };

  return {
    controller,
    follow(next) {
      unfollow();
      close();
      generation++;
      files = [];
      state.set(EMPTY);
      const show = (list: PdfFiles) => {
        files = list.files;
        state.update((s) => ({ ...s, items: files.map((f, id) => ({ id, name: f.name, ...(f.size !== undefined && { size: f.size }) })), capped: list.capped }));
      };
      unfollow = next ? next.subscribe(show) : () => {};
      if (next) show(next.get());
    },
    resize: () => nested?.session.resize(),
    destroy() {
      destroyed = true;
      unfollow();
      nested?.session.destroy();
      nested?.surface.remove();
      nested = null;
    },
  };
}
