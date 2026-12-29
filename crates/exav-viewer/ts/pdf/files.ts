/** The files inside a PDF, as an engine reports them. */
import { writable, type Store, type WritableStore } from "../core/store.js";

/** `maxAttachments` when the plugin gives none. */
export const DEFAULT_MAX_ATTACHMENTS = 1000;

export interface PdfFile {
  /** As the document has it: untrusted. */
  name: string;
  description?: string;
  /** Bytes, where the document says. */
  size?: number;
  /** Its bytes. Rejects with a `PdfFileTooBig` past `maxBytes` (0: any). */
  read(maxBytes: number): Promise<Uint8Array>;
}

export class PdfFileTooBig extends Error {
  override name = "PdfFileTooBig";
}

export interface PdfFiles {
  /** Those of the document's list, then those of attachment annotations as they are found. */
  files: readonly PdfFile[];
  /** There are more than are listed. */
  capped: boolean;
}

export interface FileList {
  store: Store<PdfFiles>;
  /** Adds what was read. A file met twice (by `key`) is listed once. `max` 0: all. */
  add(files: readonly (PdfFile & { key: string })[], cut?: boolean): void;
}

export function createFileList(max: number): FileList {
  const store: WritableStore<PdfFiles> = writable<PdfFiles>({ files: [], capped: false });
  const seen = new Set<string>();
  return {
    store,
    add(files, cut = false) {
      const { files: had, capped } = store.get();
      const next = [...had];
      let over = cut;
      for (const { key, ...file } of files) {
        if (seen.has(key)) continue;
        if (max && next.length >= max) {
          over = true;
          continue;
        }
        seen.add(key);
        next.push(file);
      }
      if (next.length !== had.length || (over && !capped)) store.set({ files: next, capped: capped || over });
    },
  };
}
