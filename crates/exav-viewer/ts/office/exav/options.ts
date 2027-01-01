import { DEFAULT_PACKAGE_LIMITS } from "../../core/detect.js";
import { DEFAULT_MAX_COMMENTS } from "../../comments/comments.js";
import type { PdfOptions } from "../../pdf/index.js";

/** What opening an Office file may use. 0: no limit. */
export interface OfficeLimits {
  /** Bytes the parts of a file may inflate to in all. Default the viewer's `maxExtractedBytes`. */
  maxExtractedBytes?: number;
  /** Entries a file's ZIP may list. Default the viewer's `maxMembers`. */
  maxArchiveEntries?: number;
  /** Bytes one part may inflate to. Default 256 MiB. */
  maxPartBytes?: number;
  /** Pages or slides laid out. Default 5000. */
  maxPages?: number;
  /** Cells of a sheet read. Default 5,000,000. */
  maxSheetCells?: number;
  /** Bytes of text of a Word file's comments, past which the list says there are more. Default 4 MiB. */
  maxCommentBytes?: number;
  /** How long the engine may take over what is asked, in milliseconds, before it is stopped. Default 120,000. */
  timeoutMs?: number;
}

/**
 * The options of `docx()`, `xlsx()`, `pptx()` and `csv()` drawn by exav's
 * engine. `comments` and `maxComments` are of a Word file.
 */
export type OfficeViewOptions = OfficeLimits & Pick<PdfOptions, "comments" | "maxComments" | "fonts" | "minZoom" | "maxZoom" | "drag" | "prerenderMargin" | "pageMaxPixels" | "detailMaxPixels" | "maxFindHits" | "outlineMaxDepth" | "outlineMaxEntries">;

export const DEFAULT_TIMEOUT_MS = 120_000;
export const DEFAULT_MAX_SHEET_CELLS = 5_000_000;

/** The numbers of the module's `setLimits`, in its order. */
export function moduleLimits(o: OfficeViewOptions): number[] {
  return [
    o.maxExtractedBytes ?? DEFAULT_PACKAGE_LIMITS.maxExtractedBytes,
    o.maxArchiveEntries ?? DEFAULT_PACKAGE_LIMITS.maxMembers,
    o.maxPartBytes ?? 256 << 20,
    o.maxPages ?? 5000,
    o.maxSheetCells ?? DEFAULT_MAX_SHEET_CELLS,
    // Pixels of the pictures in an SVG; the engine bounds the others itself.
    64 << 20,
    o.maxComments ?? DEFAULT_MAX_COMMENTS,
    o.maxCommentBytes ?? 4 << 20,
  ];
}
